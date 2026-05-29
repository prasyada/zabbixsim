#!/usr/bin/env python3
"""
Cisco ASA Firewall NetFlow v9 Simulator
Sends realistic UDP NetFlow datagrams mimicking a Cisco ASA security appliance.
ASA-specific: includes denied flows, NAT translations, VPN tunnel traffic,
security events, and asymmetric outside→inside / inside→outside patterns.

Environment variables:
  DEVICE_NAME        ASA hostname              (default: ASA-FW-01)
  DEVICE_IP          Outside/management IP     (default: 192.168.1.20)
  OUTSIDE_IP         Routable outside IP       (default: 203.0.113.10)
  INSIDE_NET         Inside subnet prefix      (default: 10.10.10)
  DMZ_NET            DMZ subnet prefix         (default: 172.16.50)
  NETFLOW_VERSION    9 only (ASA supports v9)  (default: 9)
  COLLECTOR_HOST     NetFlow collector IP      (default: 127.0.0.1)
  COLLECTOR_PORT     Collector UDP port        (default: 2055)
  EXPORT_INTERVAL    Seconds between exports   (default: 30)
  FLOWS_PER_EXPORT   Flows per export burst    (default: 25)
  LOG_LEVEL          debug/info/warning        (default: info)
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
#  Configuration
# ─────────────────────────────────────────────
DEVICE_NAME      = os.getenv("DEVICE_NAME",      "ASA-FW-01")
DEVICE_IP        = os.getenv("DEVICE_IP",        "192.168.1.20")
OUTSIDE_IP       = os.getenv("OUTSIDE_IP",       "203.0.113.10")
INSIDE_NET       = os.getenv("INSIDE_NET",       "10.10.10")
DMZ_NET          = os.getenv("DMZ_NET",          "172.16.50")
NETFLOW_VERSION  = int(os.getenv("NETFLOW_VERSION", "9"))
COLLECTOR_HOST   = os.getenv("COLLECTOR_HOST",   "127.0.0.1")
COLLECTOR_PORT   = int(os.getenv("COLLECTOR_PORT",  "2055"))
EXPORT_INTERVAL  = int(os.getenv("EXPORT_INTERVAL",  "30"))
FLOWS_PER_EXPORT = int(os.getenv("FLOWS_PER_EXPORT",  "25"))
LOG_LEVEL        = os.getenv("LOG_LEVEL",        "info").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("asa-netflow-sim")

# ─────────────────────────────────────────────
#  Traffic profiles (ASA-specific)
# ─────────────────────────────────────────────

# Protocol weights: TCP heavy (web/vpn), UDP (dns/ntp/ike), ICMP, ESP (ipsec)
PROTOCOLS = [
    (6,   "TCP"),
    (17,  "UDP"),
    (1,   "ICMP"),
    (50,  "ESP"),    # IPSec ESP — VPN tunnels
    (51,  "AH"),     # IPSec AH
    (47,  "GRE"),    # VPN overlay
]
PROTO_WEIGHTS = [50, 20, 8, 12, 3, 7]

# Port patterns for a firewall perspective
PERMITTED_DST_PORTS = [80, 443, 8080, 8443, 25, 587, 993, 995, 53, 123, 22]
DENIED_DST_PORTS    = [23, 21, 3389, 445, 135, 137, 138, 4444, 6667, 31337]
VPN_PORTS_UDP       = [500, 4500, 1194]   # IKE, NAT-T, OpenVPN

# Interface SNMP indices (ASA ifIndex)
IF_OUTSIDE  = 1   # GigabitEthernet0/0
IF_INSIDE   = 2   # GigabitEthernet0/1
IF_DMZ      = 3   # GigabitEthernet0/2
IF_MGMT     = 4   # GigabitEthernet0/3

OUTSIDE_PEERS = [f"203.0.113.{i}" for i in range(1, 50)] + \
                [f"198.51.100.{i}" for i in range(1, 30)]
BAD_IPS       = [f"{random.randint(1,220)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,253)}"
                 for _ in range(60)]
VPN_PEERS     = [f"203.0.113.{i}" for i in range(50, 100)]

def rand_outside():  return random.choice(OUTSIDE_PEERS)
def rand_bad():      return random.choice(BAD_IPS)
def rand_inside():   return f"{INSIDE_NET}.{random.randint(2, 253)}"
def rand_dmz():      return f"{DMZ_NET}.{random.randint(2, 253)}"
def rand_vpn_peer(): return random.choice(VPN_PEERS)
def rand_port():     return random.randint(1024, 65535)

# ─────────────────────────────────────────────
#  IP utilities
# ─────────────────────────────────────────────

def ip_to_bytes(ip_str):
    try:
        parts = ip_str.split(".")
        return struct.pack("!BBBB", int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]))
    except Exception:
        return b'\x00\x00\x00\x00'

def ip_to_int(ip_str):
    try:
        parts = ip_str.split(".")
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except Exception:
        return 0

# ─────────────────────────────────────────────
#  ASA flow record generator
# ─────────────────────────────────────────────

# Flow actions for ASA
FLOW_ACTIONS = ["permit", "permit", "permit", "permit", "deny", "deny"]  # 67% permit, 33% deny

def gen_asa_flow():
    """Generate a realistic ASA firewall flow record."""
    proto_entry = random.choices(PROTOCOLS, weights=PROTO_WEIGHTS)[0]
    proto_num, proto_name = proto_entry
    action = random.choice(FLOW_ACTIONS)

    # Determine traffic pattern
    pattern = random.choices(
        ["outbound", "inbound-web", "inbound-denied", "vpn-esp", "vpn-ike", "dmz", "mgmt"],
        weights=[35, 20, 15, 12, 5, 8, 5]
    )[0]

    if pattern == "outbound":
        # Inside → Outside (NAT'd)
        src_ip   = rand_inside()
        dst_ip   = rand_outside()
        src_port = rand_port()
        dst_port = random.choice(PERMITTED_DST_PORTS)
        in_if    = IF_INSIDE
        out_if   = IF_OUTSIDE
        proto_num = 6   # TCP
        tcp_flags = 0x18  # ACK+PSH
        octets   = random.randint(1000, 500_000)
        pkts     = random.randint(10, 3000)
        dscp     = random.choice([0, 10, 18, 26, 46])  # AF11/AF21/AF31/EF

    elif pattern == "inbound-web":
        # Outside → Inside (permitted web/app)
        src_ip   = rand_outside()
        dst_ip   = rand_inside()
        src_port = rand_port()
        dst_port = random.choice([80, 443, 8443])
        in_if    = IF_OUTSIDE
        out_if   = IF_INSIDE
        proto_num = 6
        tcp_flags = 0x18
        octets   = random.randint(500, 100_000)
        pkts     = random.randint(5, 1000)
        dscp     = 0
        action   = "permit"

    elif pattern == "inbound-denied":
        # Outside → Inside (BLOCKED)
        src_ip   = rand_bad()
        dst_ip   = rand_inside()
        src_port = rand_port()
        dst_port = random.choice(DENIED_DST_PORTS)
        in_if    = IF_OUTSIDE
        out_if   = IF_INSIDE
        proto_num = 6
        tcp_flags = 0x02  # SYN only (probe)
        octets   = random.randint(40, 500)
        pkts     = random.randint(1, 10)
        dscp     = 0
        action   = "deny"

    elif pattern == "vpn-esp":
        # Site-to-site VPN — ESP tunnel
        src_ip   = OUTSIDE_IP
        dst_ip   = rand_vpn_peer()
        src_port = 0
        dst_port = 0
        in_if    = IF_INSIDE
        out_if   = IF_OUTSIDE
        proto_num = 50   # ESP
        tcp_flags = 0x00
        octets   = random.randint(50_000, 5_000_000)
        pkts     = random.randint(500, 50_000)
        dscp     = 0
        action   = "permit"

    elif pattern == "vpn-ike":
        # IKE key exchange UDP 500/4500
        src_ip   = OUTSIDE_IP
        dst_ip   = rand_vpn_peer()
        src_port = random.choice([500, 4500])
        dst_port = random.choice([500, 4500])
        in_if    = IF_OUTSIDE
        out_if   = IF_INSIDE
        proto_num = 17
        tcp_flags = 0x00
        octets   = random.randint(200, 5000)
        pkts     = random.randint(2, 50)
        dscp     = 0
        action   = "permit"

    elif pattern == "dmz":
        # Inside → DMZ or outside → DMZ
        src_ip   = random.choice([rand_inside(), rand_outside()])
        dst_ip   = rand_dmz()
        src_port = rand_port()
        dst_port = random.choice([80, 443, 8080, 3306, 5432, 6379])
        in_if    = random.choice([IF_INSIDE, IF_OUTSIDE])
        out_if   = IF_DMZ
        proto_num = 6
        tcp_flags = 0x18
        octets   = random.randint(500, 200_000)
        pkts     = random.randint(5, 2000)
        dscp     = 0
        action   = "permit"

    else:  # mgmt
        # Management traffic (SSH/SNMP/NTP to ASA itself)
        src_ip   = rand_inside()
        dst_ip   = DEVICE_IP
        src_port = rand_port()
        dst_port = random.choice([22, 443, 161, 123])
        in_if    = IF_INSIDE
        out_if   = IF_MGMT
        proto_num = 6 if dst_port in [22, 443] else 17
        tcp_flags = 0x18 if proto_num == 6 else 0x00
        octets   = random.randint(200, 10_000)
        pkts     = random.randint(2, 100)
        dscp     = 0
        action   = "permit"

    duration_ms = random.randint(100, 300_000)

    return {
        "src_ip":      src_ip,
        "dst_ip":      dst_ip,
        "next_hop":    "0.0.0.0",
        "in_iface":    in_if,
        "out_iface":   out_if,
        "pkts":        pkts,
        "octets":      octets,
        "duration_ms": duration_ms,
        "src_port":    src_port,
        "dst_port":    dst_port,
        "tcp_flags":   tcp_flags,
        "protocol":    proto_num,
        "tos":         dscp << 2,
        "src_as":      random.randint(0, 65535),
        "dst_as":      random.randint(0, 65535),
        "src_mask":    24,
        "dst_mask":    24,
        "action":      action,
    }

# ─────────────────────────────────────────────
#  NetFlow v9 encoding (ASA uses v9 exclusively)
# ─────────────────────────────────────────────

NF9_TEMPLATE_ID  = 257   # Use 257 to distinguish from switch template
NF9_HEADER       = struct.Struct("!HHIIII")  # ver, count, uptime, epoch, seq, src_id
NF9_FLOWSET_HDR  = struct.Struct("!HH")      # flowset_id, length
NF9_TEMPLATE_HDR = struct.Struct("!HH")      # template_id, field_count

# ASA NetFlow v9 fields — same standard IPFIX fields + firewall action (FW_EVENT=233)
NF9_FIELDS = [
    (8,   4),   # IPV4_SRC_ADDR
    (12,  4),   # IPV4_DST_ADDR
    (15,  4),   # IPV4_NEXT_HOP
    (10,  2),   # INPUT_SNMP
    (14,  2),   # OUTPUT_SNMP
    (2,   4),   # IN_PKTS
    (1,   4),   # IN_BYTES
    (22,  4),   # FIRST_SWITCHED
    (21,  4),   # LAST_SWITCHED
    (7,   2),   # L4_SRC_PORT
    (11,  2),   # L4_DST_PORT
    (6,   1),   # TCP_FLAGS
    (4,   1),   # PROTOCOL
    (5,   1),   # TOS
    (16,  2),   # SRC_AS
    (17,  2),   # DST_AS
    (9,   1),   # SRC_MASK
    (13,  1),   # DST_MASK
    (233, 1),   # FW_EVENT (0=ignore,1=flow_create,2=flow_delete,3=flow_denied)
]
RECORD_LEN = sum(l for _, l in NF9_FIELDS)

_v9_seq           = 0
_template_sent    = False

def build_template_flowset():
    tmpl   = NF9_TEMPLATE_HDR.pack(NF9_TEMPLATE_ID, len(NF9_FIELDS))
    for ftype, flen in NF9_FIELDS:
        tmpl += struct.pack("!HH", ftype, flen)
    fs_len = 4 + len(tmpl)
    if fs_len % 4:
        tmpl  += b'\x00' * (4 - fs_len % 4)
        fs_len = 4 + len(tmpl)
    return NF9_FLOWSET_HDR.pack(0, fs_len) + tmpl

def build_data_flowset(flows, uptime_ms):
    data = b""
    for f in flows:
        start_ms = (uptime_ms - f["duration_ms"]) & 0xFFFFFFFF
        fw_event = 3 if f["action"] == "deny" else (2 if random.random() < 0.3 else 1)
        data += (
            ip_to_bytes(f["src_ip"]) +
            ip_to_bytes(f["dst_ip"]) +
            ip_to_bytes(f["next_hop"]) +
            struct.pack("!HH", f["in_iface"],  f["out_iface"]) +
            struct.pack("!II", f["pkts"],      f["octets"]) +
            struct.pack("!II", start_ms,       uptime_ms) +
            struct.pack("!HH", f["src_port"],  f["dst_port"]) +
            struct.pack("!BBB", f["tcp_flags"], f["protocol"], f["tos"]) +
            struct.pack("!HH", f["src_as"],    f["dst_as"]) +
            struct.pack("!BB", f["src_mask"],  f["dst_mask"]) +
            struct.pack("!B", fw_event)
        )
    fs_len = 4 + len(data)
    if fs_len % 4:
        data  += b'\x00' * (4 - fs_len % 4)
        fs_len = 4 + len(data)
    return NF9_FLOWSET_HDR.pack(NF9_TEMPLATE_ID, fs_len) + data

def build_netflow_v9(flows, force_template=False):
    global _v9_seq, _template_sent

    packets   = []
    now       = int(time.time())
    uptime_ms = int(time.monotonic() * 1000) & 0xFFFFFFFF
    src_id    = ip_to_int(OUTSIDE_IP) & 0xFFFF

    send_tmpl = force_template or not _template_sent
    _template_sent = True

    for chunk_start in range(0, len(flows), 20):
        chunk    = flows[chunk_start:chunk_start + 20]
        flowsets = b""
        count    = 0

        if send_tmpl and chunk_start == 0:
            flowsets += build_template_flowset()
            count    += 1

        flowsets += build_data_flowset(chunk, uptime_ms)
        count    += 1

        header = NF9_HEADER.pack(9, count, uptime_ms, now, _v9_seq, src_id)
        _v9_seq = (_v9_seq + len(chunk)) & 0xFFFFFFFF
        packets.append(header + flowsets)

    return packets

# ─────────────────────────────────────────────
#  Main export loop
# ─────────────────────────────────────────────

def main():
    log.info("=" * 65)
    log.info("ASA NetFlow Simulator starting")
    log.info(f"  Device   : {DEVICE_NAME} ({DEVICE_IP})  outside={OUTSIDE_IP}")
    log.info(f"  Version  : NetFlow v9 (ASA)")
    log.info(f"  Collector: {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    log.info(f"  Interval : {EXPORT_INTERVAL}s  |  Flows/burst: {FLOWS_PER_EXPORT}")
    log.info("=" * 65)

    sock         = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    export_count = 0
    force_tmpl   = True

    while True:
        flows = [gen_asa_flow() for _ in range(FLOWS_PER_EXPORT)]

        denied  = sum(1 for f in flows if f["action"] == "deny")
        esp     = sum(1 for f in flows if f["protocol"] == 50)
        total_b = sum(f["octets"] for f in flows)

        packets = build_netflow_v9(flows, force_template=force_tmpl)
        force_tmpl = (export_count % 10 == 0)

        total_sent = 0
        for pkt in packets:
            try:
                sock.sendto(pkt, (COLLECTOR_HOST, COLLECTOR_PORT))
                total_sent += len(pkt)
            except Exception as e:
                log.warning(f"Send error: {e}")

        export_count += 1
        log.info(
            f"[Export #{export_count}] {len(flows)} flows "
            f"({denied} denied, {esp} ESP/VPN) "
            f"{total_b:,} bytes  →  {COLLECTOR_HOST}:{COLLECTOR_PORT}"
        )

        # Randomise interval slightly to look realistic
        time.sleep(EXPORT_INTERVAL + random.uniform(-3, 3))


if __name__ == "__main__":
    main()
