#!/usr/bin/env python3
"""
Juniper EX4300 NetFlow v9 Simulator
Emits NetFlow v9 records mimicking an EX4300 access-distribution switch.

Flow mix:
  - Access-port workstation → server traffic (intra-DC east-west)
  - Inter-VLAN routing via IRB (routed at L3 on the switch)
  - Uplink flows to core switch / WAN router
  - Management plane (SSH, SNMP, ICMP) to mgmt VLAN
  - ARP/broadcast (protocol 0) summary flows

Environment variables:
  DEVICE_NAME         JNX-SW-01
  DEVICE_IP           172.28.0.31
  COLLECTOR_HOST      172.28.0.41    (Zabbix or flow collector)
  COLLECTOR_PORT      2055
  FLOW_INTERVAL       30             seconds between exports
  FLOWS_PER_EXPORT    20
  NF9_SOURCE_ID       31
"""

import os
import random
import socket
import struct
import time

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────
DEVICE_NAME      = os.environ.get("DEVICE_NAME",      "JNX-SW-01")
DEVICE_IP        = os.environ.get("DEVICE_IP",        "172.28.0.31")
COLLECTOR_HOST   = os.environ.get("COLLECTOR_HOST",   "172.28.0.41")
COLLECTOR_PORT   = int(os.environ.get("COLLECTOR_PORT", "2055"))
FLOW_INTERVAL    = int(os.environ.get("FLOW_INTERVAL",  "30"))
FLOWS_PER_EXPORT = int(os.environ.get("FLOWS_PER_EXPORT", "20"))
NF9_SOURCE_ID    = int(os.environ.get("NF9_SOURCE_ID",   "31"))

NF9_TEMPLATE_ID  = 259    # Juniper switch template

# ─────────────────────────────────────────────
#  NetFlow v9 field types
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
NF9_DIRECTION       =  61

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
    (NF9_FIRST_SWITCHED,  4),
    (NF9_LAST_SWITCHED,   4),
    (NF9_DIRECTION,       1),
]

TEMPLATE_DATA_LEN = sum(length for _, length in TEMPLATE_FIELDS)

# ─────────────────────────────────────────────
#  Network topology helpers
# ─────────────────────────────────────────────
ACCESS_HOSTS  = [f"10.10.{vlan}.{h}" for vlan in (10, 20) for h in range(10, 50)]
SERVER_HOSTS  = [f"10.10.20.{h}" for h in range(100, 130)]
MGMT_HOSTS    = ["192.168.1.31", "192.168.1.32", "192.168.1.1"]
CORE_ROUTER   = "192.168.1.10"
INTERNET_POOL = [f"203.0.113.{x}" for x in range(1, 50)]
DNS_SERVER    = "8.8.8.8"

WELL_KNOWN_PORTS = {
    6:  [22, 80, 443, 8080, 3389, 3306, 5432, 6443],
    17: [53, 161, 162, 514, 123, 4500, 500],
    1:  [0],
}


def rip(hosts):
    return random.choice(hosts)

def pack_ip(ip_str):
    return socket.inet_aton(ip_str)

def rand_port(proto, known=False):
    if known and proto in WELL_KNOWN_PORTS:
        return random.choice(WELL_KNOWN_PORTS[proto])
    return random.randint(1024, 65535)

def rand_flags():
    patterns = [0x02, 0x12, 0x18, 0x10, 0x04, 0x11]
    return random.choice(patterns)

def rand_bytes_pkts():
    pkts  = random.randint(10, 5000)
    bytes_  = pkts * random.randint(64, 1460)
    return bytes_, pkts

def sysuptime():
    return int(time.monotonic() * 1000) % 0xFFFFFFFF


# ─────────────────────────────────────────────
#  NetFlow v9 packet builders
# ─────────────────────────────────────────────
def build_template_flowset():
    """NetFlow v9 Template FlowSet (FlowSetID=0)"""
    body = struct.pack(">HH", NF9_TEMPLATE_ID, len(TEMPLATE_FIELDS))
    for field_type, field_len in TEMPLATE_FIELDS:
        body += struct.pack(">HH", field_type, field_len)
    pad = (4 - (len(body) + 4) % 4) % 4
    flowset_id = 0
    length     = 4 + len(body) + pad
    header = struct.pack(">HH", flowset_id, length)
    return header + body + b"\x00" * pad


def build_data_flowset(flows):
    """NetFlow v9 Data FlowSet using our template"""
    body = b""
    for f in flows:
        body += struct.pack(
            ">4s4sBHHIIHH4sHHBBII B",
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
            0,                   # TOS
            f["first_ts"],
            f["last_ts"],
            f["direction"],
        )
    pad = (4 - (len(body) + 4) % 4) % 4
    length = 4 + len(body) + pad
    header = struct.pack(">HH", NF9_TEMPLATE_ID, length)
    return header + body + b"\x00" * pad


def build_nf9_packet(seq_num, template_flowset, data_flowset):
    """Assemble full NetFlow v9 export packet"""
    uptime  = sysuptime()
    unix_ts = int(time.time())
    num_flowsets = 2 if template_flowset else 1

    hdr = struct.pack(">HHIIII",
        9,           # version
        num_flowsets,
        uptime,
        unix_ts,
        seq_num,
        NF9_SOURCE_ID,
    )
    payload = b""
    if template_flowset:
        payload += template_flowset
    payload += data_flowset
    return hdr + payload


# ─────────────────────────────────────────────
#  Flow scenario generators
# ─────────────────────────────────────────────
def flow_access_to_server():
    proto = random.choice([6, 6, 6, 17])
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    return {
        "src_ip":    rip(ACCESS_HOSTS),
        "dst_ip":    rip(SERVER_HOSTS),
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  rand_port(proto, known=True),
        "bytes":     byt,
        "pkts":      pkt,
        "in_snmp":   random.randint(1, 24),
        "out_snmp":  random.randint(25, 28),   # uplink xe-0/0/*
        "next_hop":  rip(SERVER_HOSTS),
        "src_as":    0,
        "dst_as":    0,
        "tcp_flags": rand_flags(),
        "first_ts":  max(0, ts - random.randint(1000, 30000)),
        "last_ts":   ts,
        "direction": 0,
    }

def flow_inter_vlan():
    """IRB-routed inter-VLAN flow"""
    proto = 6
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    return {
        "src_ip":    f"10.10.10.{random.randint(10,40)}",
        "dst_ip":    f"10.10.20.{random.randint(10,40)}",
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  rand_port(proto, known=True),
        "bytes":     byt,
        "pkts":      pkt,
        "in_snmp":   random.randint(1, 10),
        "out_snmp":  random.randint(11, 24),
        "next_hop":  "10.10.20.1",
        "src_as":    0,
        "dst_as":    0,
        "tcp_flags": rand_flags(),
        "first_ts":  max(0, sysuptime() - random.randint(500, 10000)),
        "last_ts":   ts,
        "direction": 0,
    }

def flow_uplink_to_core():
    proto = random.choice([6, 17, 1])
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    return {
        "src_ip":    rip(ACCESS_HOSTS),
        "dst_ip":    rip(INTERNET_POOL),
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  rand_port(proto, known=True),
        "bytes":     byt * 3,
        "pkts":      pkt * 3,
        "in_snmp":   random.randint(1, 24),
        "out_snmp":  random.randint(25, 28),
        "next_hop":  CORE_ROUTER,
        "src_as":    65001,
        "dst_as":    random.randint(1, 65500),
        "tcp_flags": rand_flags(),
        "first_ts":  max(0, ts - random.randint(1000, 60000)),
        "last_ts":   ts,
        "direction": 0,
    }

def flow_management():
    proto = random.choice([6, 17])
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    return {
        "src_ip":    rip(MGMT_HOSTS),
        "dst_ip":    DEVICE_IP,
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  random.choice([22, 161, 162]),
        "bytes":     byt // 10,
        "pkts":      pkt // 10,
        "in_snmp":   28,    # management port
        "out_snmp":  0,
        "next_hop":  "0.0.0.0",
        "src_as":    0,
        "dst_as":    0,
        "tcp_flags": 0x18,
        "first_ts":  max(0, ts - random.randint(100, 5000)),
        "last_ts":   ts,
        "direction": 1,
    }

def flow_dns():
    proto = 17
    ts = sysuptime()
    return {
        "src_ip":    rip(ACCESS_HOSTS),
        "dst_ip":    DNS_SERVER,
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  53,
        "bytes":     random.randint(80, 512),
        "pkts":      random.randint(1, 3),
        "in_snmp":   random.randint(1, 24),
        "out_snmp":  random.randint(25, 28),
        "next_hop":  CORE_ROUTER,
        "src_as":    65001,
        "dst_as":    0,
        "tcp_flags": 0,
        "first_ts":  max(0, ts - random.randint(100, 2000)),
        "last_ts":   ts,
        "direction": 0,
    }

FLOW_GENERATORS = [
    (flow_access_to_server, 4),
    (flow_inter_vlan,       3),
    (flow_uplink_to_core,   2),
    (flow_management,       1),
    (flow_dns,              2),
]

def pick_flow():
    pool  = [g for g, w in FLOW_GENERATORS for _ in range(w)]
    gen   = random.choice(pool)
    return gen()


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────
def main():
    sock     = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seq_num  = random.randint(1, 1000)
    export_n = 0

    print(f"[NF9] {DEVICE_NAME} ({DEVICE_IP}) → {COLLECTOR_HOST}:{COLLECTOR_PORT} "
          f"every {FLOW_INTERVAL}s, {FLOWS_PER_EXPORT} flows/export",
          flush=True)

    while True:
        flows = [pick_flow() for _ in range(FLOWS_PER_EXPORT)]

        include_template = (export_n % 20 == 0)
        tmpl   = build_template_flowset() if include_template else None
        data   = build_data_flowset(flows)
        packet = build_nf9_packet(seq_num, tmpl, data)

        try:
            sock.sendto(packet, (COLLECTOR_HOST, COLLECTOR_PORT))
            print(f"[NF9] seq={seq_num} sent {len(flows)} flows "
                  f"({len(packet)} bytes) tmpl={'yes' if tmpl else 'no'}",
                  flush=True)
        except Exception as exc:
            print(f"[NF9] send error: {exc}", flush=True)

        seq_num  += 1
        export_n += 1
        time.sleep(FLOW_INTERVAL)


if __name__ == "__main__":
    main()
