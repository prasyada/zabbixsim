#!/usr/bin/env python3
"""
Cisco Router NetFlow v9 Simulator
Emits realistic NetFlow v9 UDP datagrams for a Cisco ISR router.

Traffic patterns reflect router behavior:
  - BGP peering traffic (TCP 179)
  - OSPF hello / LSA traffic (proto 89)
  - WAN transit flows (internet-bound)
  - LAN-to-WAN routed flows (inter-subnet routing)
  - MPLS-encapsulated flows (router2 only)
  - Management flows (SSH, SNMP, NTP)
  - Switch-originated flows routed through this router
    → References switch IPs (192.168.1.10/11/12) as sources

Environment variables:
  DEVICE_NAME        Router hostname           (default: ROUTER-01)
  DEVICE_IP          Router management IP      (default: 192.168.1.1)
  WAN_IP             WAN / outside IP          (default: 203.0.113.1)
  PEER_ROUTER_IP     IP of peer router         (default: 10.1.0.2)
  SWITCH_NETS        Comma-separated switch IPs connected via this router
  MPLS_ENABLED       true/false                (default: false)
  COLLECTOR_HOST     NetFlow collector IP      (default: 127.0.0.1)
  COLLECTOR_PORT     Collector UDP port        (default: 2055)
  EXPORT_INTERVAL    Seconds between exports   (default: 30)
  FLOWS_PER_EXPORT   Flows per burst           (default: 25)
"""

import os
import sys
import time
import socket
import struct
import random
import logging
from datetime import datetime

# ─────────────────────────────────────────────
#  Config from environment
# ─────────────────────────────────────────────
DEVICE_NAME      = os.getenv("DEVICE_NAME",      "ROUTER-01")
DEVICE_IP        = os.getenv("DEVICE_IP",        "192.168.1.1")
WAN_IP           = os.getenv("WAN_IP",           "203.0.113.1")
PEER_ROUTER_IP   = os.getenv("PEER_ROUTER_IP",   "10.1.0.2")
MPLS_ENABLED     = os.getenv("MPLS_ENABLED",     "false").lower() == "true"
COLLECTOR_HOST   = os.getenv("COLLECTOR_HOST",   "127.0.0.1")
COLLECTOR_PORT   = int(os.getenv("COLLECTOR_PORT",   "2055"))
EXPORT_INTERVAL  = int(os.getenv("EXPORT_INTERVAL",  "30"))
FLOWS_PER_EXPORT = int(os.getenv("FLOWS_PER_EXPORT",  "25"))

# Switch IPs that are connected to this router (CDP neighbors)
_switch_nets_env = os.getenv("SWITCH_NETS", "192.168.1.10,192.168.1.11,192.168.1.12")
SWITCH_IPS = [s.strip() for s in _switch_nets_env.split(",") if s.strip()]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("router-netflow-sim")

# ─────────────────────────────────────────────
#  NetFlow v9 structures
# ─────────────────────────────────────────────
NF9_VERSION       = 9
NF9_TEMPLATE_ID   = 258      # Distinct from switch(256) and firewall(257)
NF9_FLOWSET_ID    = 0        # Template flowset

# Field type → length (bytes)
TEMPLATE_FIELDS = [
    (1,   4),   # IN_BYTES
    (2,   4),   # IN_PKTS
    (4,   1),   # PROTOCOL
    (5,   1),   # TOS
    (6,   1),   # TCP_FLAGS
    (7,   2),   # L4_SRC_PORT
    (8,   4),   # IPV4_SRC_ADDR
    (9,   1),   # SRC_MASK
    (10,  2),   # INPUT_SNMP
    (11,  2),   # L4_DST_PORT
    (12,  4),   # IPV4_DST_ADDR
    (13,  1),   # DST_MASK
    (14,  2),   # OUTPUT_SNMP
    (15,  4),   # IPV4_NEXT_HOP
    (16,  2),   # SRC_AS
    (17,  2),   # DST_AS
    (21,  4),   # LAST_SWITCHED
    (22,  4),   # FIRST_SWITCHED
    (23,  4),   # OUT_BYTES
    (24,  4),   # OUT_PKTS
]

RECORD_LEN = sum(length for _, length in TEMPLATE_FIELDS)
NUM_FIELDS = len(TEMPLATE_FIELDS)

# Header: version(2), count(2), uptime(4), epoch(4), seq(4), src_id(4) = 20 bytes
NF9_HEADER = struct.Struct("!HHIIII")
TEMPLATE_HEADER  = struct.Struct("!HH")    # flowset_id, length
TEMPLATE_RECORD  = struct.Struct("!HH")    # field_type, field_length
DATA_FLOWSET_HDR = struct.Struct("!HH")    # template_id, length


def ip_to_int(ip_str):
    parts = ip_str.split(".")
    r = 0
    for p in parts:
        r = (r << 8) | int(p)
    return r


def rand_ip_in_prefix(prefix):
    """Return a random IP in a /24 prefix like '10.10.0'."""
    return f"{prefix}.{random.randint(2, 254)}"


def rand_internet_ip():
    """Return a plausible public internet IP."""
    prefixes = [
        "8.8", "1.1", "104.16", "151.101", "13.107",
        "54.192", "172.217", "31.13", "185.60", "157.240",
    ]
    p = random.choice(prefixes)
    return f"{p}.{random.randint(1,254)}.{random.randint(1,254)}"


# ─────────────────────────────────────────────
#  Traffic patterns
# ─────────────────────────────────────────────

def make_bgp_flow(uptime_ms):
    """BGP keepalive/update between this router and a peer."""
    src, dst = random.choice([
        (DEVICE_IP, PEER_ROUTER_IP),
        (PEER_ROUTER_IP, DEVICE_IP),
    ])
    pkts  = random.randint(1, 5)
    nbytes = pkts * random.randint(19, 200)
    dur   = random.randint(0, 60000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=6, tos=0, tcp_flags=0x18,  # ACK+PSH
        src_port=179 if src == DEVICE_IP else random.randint(49152, 65535),
        src_ip=ip_to_int(src), src_mask=32,  input_snmp=3,
        dst_port=random.randint(49152, 65535) if src == DEVICE_IP else 179,
        dst_ip=ip_to_int(dst), dst_mask=32, output_snmp=4,
        next_hop=ip_to_int(dst), src_as=65001, dst_as=65000,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes // 2, out_pkts=max(1, pkts // 2),
    )


def make_ospf_flow(uptime_ms):
    """OSPF hello/LSA between router and a switch or peer router."""
    peers = SWITCH_IPS + [PEER_ROUTER_IP]
    peer  = random.choice(peers)
    src, dst = random.choice([(DEVICE_IP, peer), (peer, DEVICE_IP)])
    pkts  = random.randint(1, 3)
    nbytes = pkts * random.randint(44, 256)
    dur   = random.randint(0, 10000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=89, tos=0xC0, tcp_flags=0,
        src_port=0, src_ip=ip_to_int(src), src_mask=32, input_snmp=1,
        dst_port=0, dst_ip=ip_to_int("224.0.0.5"), dst_mask=32, output_snmp=2,
        next_hop=0, src_as=0, dst_as=0,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes, out_pkts=pkts,
    )


def make_lan_to_wan_flow(uptime_ms):
    """A LAN host (behind a switch) routing out through this router to the internet."""
    switch_prefix = random.choice(["192.168.10", "192.168.20", "10.10.1", "172.16.1"])
    src_ip  = rand_ip_in_prefix(switch_prefix)
    dst_ip  = rand_internet_ip()
    proto   = random.choices([6, 17, 1], weights=[65, 25, 10])[0]
    if proto == 6:
        sport = random.randint(49152, 65535)
        dport = random.choice([80, 443, 22, 8080, 8443])
        flags = 0x18
    elif proto == 17:
        sport = random.randint(49152, 65535)
        dport = random.choice([53, 123, 514])
        flags = 0
    else:
        sport = dport = flags = 0
    pkts   = random.randint(5, 500)
    nbytes = pkts * random.randint(64, 1400)
    dur    = random.randint(1000, 300000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=proto, tos=0, tcp_flags=flags,
        src_port=sport, src_ip=ip_to_int(src_ip), src_mask=24, input_snmp=1,
        dst_port=dport, dst_ip=ip_to_int(dst_ip), dst_mask=0, output_snmp=3,
        next_hop=ip_to_int(WAN_IP), src_as=65001, dst_as=random.randint(1000, 65000),
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes // 4, out_pkts=max(1, pkts // 4),
    )


def make_wan_to_lan_flow(uptime_ms):
    """Inbound internet traffic routed to an internal LAN."""
    switch_prefix = random.choice(["192.168.10", "192.168.20", "10.10.1", "172.16.1"])
    dst_ip  = rand_ip_in_prefix(switch_prefix)
    src_ip  = rand_internet_ip()
    proto   = random.choices([6, 17], weights=[75, 25])[0]
    dport   = random.choice([80, 443, 22, 3389, 8080])
    sport   = random.randint(49152, 65535)
    pkts    = random.randint(3, 200)
    nbytes  = pkts * random.randint(64, 1400)
    dur     = random.randint(1000, 120000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=proto, tos=0, tcp_flags=0x18,
        src_port=sport, src_ip=ip_to_int(src_ip), src_mask=0, input_snmp=3,
        dst_port=dport, dst_ip=ip_to_int(dst_ip), dst_mask=24, output_snmp=1,
        next_hop=ip_to_int(dst_ip), src_as=random.randint(1000, 65000), dst_as=65001,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes * 2, out_pkts=pkts * 2,
    )


def make_inter_router_flow(uptime_ms):
    """Traffic between the two routers (P2P link 10.1.0.x)."""
    src, dst = random.choice([
        (DEVICE_IP, PEER_ROUTER_IP),
        (PEER_ROUTER_IP, DEVICE_IP),
    ])
    proto  = random.choices([6, 17, 89], weights=[50, 30, 20])[0]
    sport  = random.randint(1024, 65535)
    dport  = random.randint(1024, 65535)
    pkts   = random.randint(1, 50)
    nbytes = pkts * random.randint(64, 1500)
    dur    = random.randint(0, 30000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=proto, tos=0, tcp_flags=0x10,
        src_port=sport, src_ip=ip_to_int(src), src_mask=30, input_snmp=4,
        dst_port=dport, dst_ip=ip_to_int(dst), dst_mask=30, output_snmp=4,
        next_hop=ip_to_int(dst), src_as=65001, dst_as=65001,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes, out_pkts=pkts,
    )


def make_switch_to_switch_routed_flow(uptime_ms):
    """Traffic between two switch subnets routed through this router."""
    if len(SWITCH_IPS) < 2:
        return make_lan_to_wan_flow(uptime_ms)
    src_sw, dst_sw = random.sample(SWITCH_IPS, 2)
    src_prefix = "192.168." + src_sw.split(".")[-1] + "0"
    dst_prefix = "192.168." + dst_sw.split(".")[-1] + "0"
    src_ip = rand_ip_in_prefix(src_prefix[:src_prefix.rfind(".")])
    dst_ip = rand_ip_in_prefix(dst_prefix[:dst_prefix.rfind(".")])
    proto  = random.choices([6, 17, 1], weights=[60, 30, 10])[0]
    sport  = random.randint(49152, 65535)
    dport  = random.choice([22, 80, 443, 8080, 3389, 5900])
    pkts   = random.randint(5, 300)
    nbytes = pkts * random.randint(64, 1400)
    dur    = random.randint(1000, 60000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=proto, tos=0, tcp_flags=0x18,
        src_port=sport, src_ip=ip_to_int(src_ip), src_mask=24, input_snmp=1,
        dst_port=dport, dst_ip=ip_to_int(dst_ip), dst_mask=24, output_snmp=2,
        next_hop=ip_to_int(dst_sw), src_as=65001, dst_as=65001,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes, out_pkts=pkts,
    )


def make_mgmt_flow(uptime_ms):
    """Management traffic: SSH/SNMP/NTP to/from the router."""
    direction = random.choice(["in", "out"])
    mgmt_ip   = random.choice(SWITCH_IPS + [PEER_ROUTER_IP])
    proto     = random.choices([6, 17], weights=[60, 40])[0]
    if proto == 6:
        dport = 22
        sport = random.randint(49152, 65535)
        flags = 0x18
    else:
        dport = random.choice([161, 162, 123])
        sport = random.randint(49152, 65535)
        flags = 0
    src_ip = DEVICE_IP if direction == "out" else mgmt_ip
    dst_ip = mgmt_ip   if direction == "out" else DEVICE_IP
    pkts   = random.randint(1, 20)
    nbytes = pkts * random.randint(64, 512)
    dur    = random.randint(0, 5000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=proto, tos=0, tcp_flags=flags,
        src_port=sport, src_ip=ip_to_int(src_ip), src_mask=32, input_snmp=5,
        dst_port=dport, dst_ip=ip_to_int(dst_ip), dst_mask=32, output_snmp=1,
        next_hop=ip_to_int(dst_ip), src_as=0, dst_as=0,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes // 2, out_pkts=max(1, pkts // 2),
    )


def make_mpls_flow(uptime_ms):
    """MPLS-switched flow (used when MPLS_ENABLED=true)."""
    src_prefix = "172.16." + str(random.randint(1, 50))
    dst_prefix = "172.16." + str(random.randint(51, 100))
    src_ip = rand_ip_in_prefix(src_prefix)
    dst_ip = rand_ip_in_prefix(dst_prefix)
    pkts   = random.randint(10, 1000)
    nbytes = pkts * random.randint(64, 1500)
    dur    = random.randint(5000, 600000)
    return dict(
        in_bytes=nbytes, in_pkts=pkts,
        protocol=6, tos=0, tcp_flags=0x18,
        src_port=random.randint(49152, 65535),
        src_ip=ip_to_int(src_ip), src_mask=24, input_snmp=4,
        dst_port=random.choice([80, 443, 8080]),
        dst_ip=ip_to_int(dst_ip), dst_mask=24, output_snmp=3,
        next_hop=ip_to_int(PEER_ROUTER_IP), src_as=65001, dst_as=65001,
        last_sw=uptime_ms, first_sw=uptime_ms - dur,
        out_bytes=nbytes, out_pkts=pkts,
    )


# ─────────────────────────────────────────────
#  Traffic pattern weights
# ─────────────────────────────────────────────
PATTERN_FUNCS   = [make_lan_to_wan_flow, make_wan_to_lan_flow,
                   make_switch_to_switch_routed_flow, make_inter_router_flow,
                   make_bgp_flow, make_ospf_flow, make_mgmt_flow]
PATTERN_WEIGHTS = [30, 20, 20, 10, 8, 7, 5]

if MPLS_ENABLED:
    PATTERN_FUNCS.append(make_mpls_flow)
    PATTERN_WEIGHTS.append(15)


# ─────────────────────────────────────────────
#  Packet builders
# ─────────────────────────────────────────────

def build_template_flowset():
    """Build a NetFlow v9 template flowset."""
    # Template record: template_id + field_count + field definitions
    tpl_record = struct.pack("!HH", NF9_TEMPLATE_ID, NUM_FIELDS)
    for ftype, flen in TEMPLATE_FIELDS:
        tpl_record += struct.pack("!HH", ftype, flen)

    # Flowset header: flowset_id=0, length = 4 (header) + len(record)
    total_len = 4 + len(tpl_record)
    # Pad to 4-byte boundary
    if total_len % 4:
        pad = 4 - (total_len % 4)
        tpl_record += b"\x00" * pad
        total_len += pad
    hdr = struct.pack("!HH", NF9_FLOWSET_ID, total_len)
    return hdr + tpl_record


def build_data_record(flow):
    """Pack a single flow record according to TEMPLATE_FIELDS."""
    field_map = {
        1:  ("in_bytes",  4),
        2:  ("in_pkts",   4),
        4:  ("protocol",  1),
        5:  ("tos",       1),
        6:  ("tcp_flags", 1),
        7:  ("src_port",  2),
        8:  ("src_ip",    4),
        9:  ("src_mask",  1),
        10: ("input_snmp",2),
        11: ("dst_port",  2),
        12: ("dst_ip",    4),
        13: ("dst_mask",  1),
        14: ("output_snmp",2),
        15: ("next_hop",  4),
        16: ("src_as",    2),
        17: ("dst_as",    2),
        21: ("last_sw",   4),
        22: ("first_sw",  4),
        23: ("out_bytes", 4),
        24: ("out_pkts",  4),
    }
    data = b""
    for ftype, flen in TEMPLATE_FIELDS:
        key, _ = field_map[ftype]
        val = flow.get(key, 0) & ((1 << (flen * 8)) - 1)
        data += val.to_bytes(flen, "big")
    return data


def build_data_flowset(flows):
    """Wrap multiple flow records into a data flowset."""
    records = b"".join(build_data_record(f) for f in flows)
    total_len = 4 + len(records)
    if total_len % 4:
        pad = 4 - total_len % 4
        records += b"\x00" * pad
        total_len += pad
    hdr = struct.pack("!HH", NF9_TEMPLATE_ID, total_len)
    return hdr + records


def build_nf9_packet(template_flowset, data_flowset, uptime_ms, seq, src_id):
    """Assemble a complete NetFlow v9 UDP payload."""
    count   = 2   # 1 template flowset + 1 data flowset
    epoch   = int(time.time())
    payload = template_flowset + data_flowset
    header  = NF9_HEADER.pack(NF9_VERSION, count, uptime_ms, epoch, seq, src_id)
    return header + payload


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    start_time = time.time()
    seq = random.randint(1, 10000)
    src_id = int(ip_to_int(DEVICE_IP)) & 0xFFFFFFFF

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    log.info("=" * 60)
    log.info("  Cisco Router NetFlow v9 Simulator")
    log.info(f"  Device   : {DEVICE_NAME}  ({DEVICE_IP})")
    log.info(f"  WAN IP   : {WAN_IP}")
    log.info(f"  Peer RTR : {PEER_ROUTER_IP}")
    log.info(f"  Switches : {', '.join(SWITCH_IPS)}")
    log.info(f"  MPLS     : {'enabled' if MPLS_ENABLED else 'disabled'}")
    log.info(f"  Template : NetFlow v9  (template ID={NF9_TEMPLATE_ID})")
    log.info(f"  Collector: {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    log.info(f"  Interval : {EXPORT_INTERVAL}s  |  Flows/burst: {FLOWS_PER_EXPORT}")
    log.info("=" * 60)

    template_flowset = build_template_flowset()
    export_num = 0

    while True:
        uptime_ms = int((time.time() - start_time) * 1000) & 0xFFFFFFFF

        flows = []
        for _ in range(FLOWS_PER_EXPORT):
            fn = random.choices(PATTERN_FUNCS, weights=PATTERN_WEIGHTS, k=1)[0]
            flows.append(fn(uptime_ms))

        data_flowset = build_data_flowset(flows)
        packet       = build_nf9_packet(template_flowset, data_flowset, uptime_ms, seq, src_id)

        # Count bytes
        total_bytes = sum(f["in_bytes"] for f in flows)
        bgp_flows   = sum(1 for f in flows if f["dst_port"] == 179 or f["src_port"] == 179)
        ospf_flows  = sum(1 for f in flows if f["protocol"] == 89)

        try:
            sock.sendto(packet, (COLLECTOR_HOST, COLLECTOR_PORT))
            export_num += 1
            seq = (seq + 1) & 0xFFFFFFFF
            log.info(
                f"[Export #{export_num}] {len(flows)} flows "
                f"({bgp_flows} BGP, {ospf_flows} OSPF) "
                f"{total_bytes:,} bytes  →  {COLLECTOR_HOST}:{COLLECTOR_PORT}"
            )
        except Exception as e:
            log.warning(f"[Export #{export_num}] Send failed: {e}")

        time.sleep(EXPORT_INTERVAL)


if __name__ == "__main__":
    main()
