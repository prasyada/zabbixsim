#!/usr/bin/env python3
"""
Cisco Switch NetFlow v5/v9 Simulator
Sends realistic UDP NetFlow datagrams that mimic a Cisco switch exporting flows.

Environment variables:
  DEVICE_NAME        Hostname of the simulated switch  (default: CORE-SW-01)
  DEVICE_IP          Management IP of the switch        (default: 192.168.1.10)
  NETFLOW_VERSION    5 or 9                             (default: 9)
  COLLECTOR_HOST     NetFlow collector IP               (default: 0.0.0.0 = broadcast to stdout only)
  COLLECTOR_PORT     Collector UDP port                 (default: 2055)
  EXPORT_INTERVAL    Seconds between flow export bursts (default: 30)
  FLOWS_PER_EXPORT   Number of flows per export burst   (default: 20)
  LOG_LEVEL          debug / info / warning             (default: info)
"""

import os
import sys
import time
import socket
import struct
import random
import logging
import ipaddress
from datetime import datetime

# ─────────────────────────────────────────────
#  Configuration from environment
# ─────────────────────────────────────────────
DEVICE_NAME      = os.getenv("DEVICE_NAME",      "CORE-SW-01")
DEVICE_IP        = os.getenv("DEVICE_IP",        "192.168.1.10")
NETFLOW_VERSION  = int(os.getenv("NETFLOW_VERSION", "9"))
COLLECTOR_HOST   = os.getenv("COLLECTOR_HOST",   "127.0.0.1")
COLLECTOR_PORT   = int(os.getenv("COLLECTOR_PORT",  "2055"))
EXPORT_INTERVAL  = int(os.getenv("EXPORT_INTERVAL",  "30"))
FLOWS_PER_EXPORT = int(os.getenv("FLOWS_PER_EXPORT",  "20"))
LOG_LEVEL        = os.getenv("LOG_LEVEL",        "info").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("netflow-sim")

# ─────────────────────────────────────────────
#  Realistic traffic profiles for a Cisco switch
# ─────────────────────────────────────────────

PROTOCOLS = [
    (6,  "TCP"),
    (17, "UDP"),
    (1,  "ICMP"),
    (89, "OSPF"),
    (88, "EIGRP"),
]

# Weighted protocol selection (TCP most common)
PROTO_WEIGHTS = [60, 25, 8, 4, 3]

# Common port pairs (src_port, dst_port, description)
TCP_PORT_PAIRS = [
    (random.randint(49152, 65535), 443,  "HTTPS"),
    (random.randint(49152, 65535), 80,   "HTTP"),
    (random.randint(49152, 65535), 22,   "SSH"),
    (random.randint(49152, 65535), 179,  "BGP"),
    (random.randint(49152, 65535), 23,   "Telnet"),
    (random.randint(49152, 65535), 8080, "HTTP-Alt"),
    (random.randint(49152, 65535), 8443, "HTTPS-Alt"),
]

UDP_PORT_PAIRS = [
    (random.randint(49152, 65535), 53,   "DNS"),
    (random.randint(49152, 65535), 161,  "SNMP"),
    (random.randint(49152, 65535), 162,  "SNMP-Trap"),
    (random.randint(49152, 65535), 123,  "NTP"),
    (random.randint(49152, 65535), 514,  "Syslog"),
    (random.randint(49152, 65535), 4789, "VXLAN"),
    (random.randint(49152, 65535), 2055, "NetFlow"),
]

# Subnets present in a typical campus network
SUBNETS = [
    "10.0.1",     # Server VLAN
    "10.0.2",     # User VLAN
    "10.0.3",     # Voice VLAN
    "10.0.10",    # Management VLAN
    "10.0.20",    # WiFi VLAN
    "192.168.1",  # Core routing
    "172.16.0",   # Data center
    "172.16.1",   # Storage
]

# DSCP markings common in enterprise networks
DSCP_VALUES = [0, 8, 16, 24, 32, 40, 46, 48]   # BE, CS1, CS2, CS3, CS4, CS5, EF, CS6

def rand_ip(subnet=None):
    if subnet is None:
        subnet = random.choice(SUBNETS)
    return f"{subnet}.{random.randint(1, 254)}"

def ip_to_bytes(ip_str):
    return socket.inet_aton(ip_str)

def ip_to_int(ip_str):
    return struct.unpack("!I", socket.inet_aton(ip_str))[0]

# ─────────────────────────────────────────────
#  Flow record generation
# ─────────────────────────────────────────────

def gen_flow_record(src_subnet=None, dst_subnet=None):
    """Generate a single realistic flow record dict."""
    proto_idx  = random.choices(range(len(PROTOCOLS)), weights=PROTO_WEIGHTS)[0]
    proto_num, proto_name = PROTOCOLS[proto_idx]

    if proto_num == 6:    # TCP
        sp, dp, svc = random.choice(TCP_PORT_PAIRS)
    elif proto_num == 17: # UDP
        sp, dp, svc = random.choice(UDP_PORT_PAIRS)
    else:
        sp, dp, svc = 0, 0, proto_name

    src_ip = rand_ip(src_subnet)
    dst_ip = rand_ip(dst_subnet)

    duration_ms  = random.randint(50, 120000)      # 50ms – 2min
    pkts         = max(1, duration_ms // random.randint(10, 200))
    pkt_size     = random.randint(64, 1500)
    octets       = pkts * pkt_size

    # TCP flags (SYN=0x02, SYN-ACK=0x12, ACK=0x10, FIN-ACK=0x11, RST=0x04)
    tcp_flags = random.choice([0x02, 0x12, 0x10, 0x11, 0x04]) if proto_num == 6 else 0

    in_iface  = random.randint(1, 48)
    out_iface = random.randint(1, 52)

    return {
        "src_ip":      src_ip,
        "dst_ip":      dst_ip,
        "src_port":    sp,
        "dst_port":    dp,
        "protocol":    proto_num,
        "proto_name":  proto_name,
        "service":     svc,
        "pkts":        pkts,
        "octets":      octets,
        "duration_ms": duration_ms,
        "tcp_flags":   tcp_flags,
        "tos":         random.choice(DSCP_VALUES) << 2,
        "in_iface":    in_iface,
        "out_iface":   out_iface,
        "next_hop":    rand_ip("192.168.1"),
        "src_as":      random.choice([65001, 65002, 65100, 0]),
        "dst_as":      random.choice([65001, 65002, 65100, 0]),
        "src_mask":    24,
        "dst_mask":    24,
    }

# ─────────────────────────────────────────────
#  NetFlow v5 encoder
# ─────────────────────────────────────────────
# Header: 24 bytes
# Record: 48 bytes each, max 30 records per datagram

NF5_HEADER = struct.Struct("!HHIIIIBBH")
NF5_RECORD = struct.Struct("!IIIHHIIIHHBBBBHHBBH")

_v5_seq = 0
_v5_uptime_ms = int(time.time() * 1000) % 0xFFFFFFFF

def build_netflow_v5(flows):
    global _v5_seq, _v5_uptime_ms

    packets = []
    for chunk_start in range(0, len(flows), 30):
        chunk = flows[chunk_start:chunk_start + 30]
        count = len(chunk)
        now = int(time.time())
        uptime_ms = int(time.monotonic() * 1000) & 0xFFFFFFFF

        header = NF5_HEADER.pack(
            5,          # version
            count,
            uptime_ms,
            now,        # unix_secs
            0,          # unix_nsecs
            _v5_seq,
            0,          # engine_type
            0,          # engine_id
            0,          # sampling_interval
        )
        _v5_seq = (_v5_seq + count) & 0xFFFFFFFF

        records_bytes = b""
        for f in chunk:
            start_time = (uptime_ms - f["duration_ms"]) & 0xFFFFFFFF
            records_bytes += NF5_RECORD.pack(
                ip_to_int(f["src_ip"]),
                ip_to_int(f["dst_ip"]),
                ip_to_int(f["next_hop"]),
                f["in_iface"],
                f["out_iface"],
                f["pkts"],
                f["octets"],
                start_time,
                uptime_ms,
                f["src_port"],
                f["dst_port"],
                0,                    # pad
                f["tcp_flags"],
                f["protocol"],
                f["tos"],
                f["src_as"],
                f["dst_as"],
                f["src_mask"],
                f["dst_mask"],
                0,                    # pad2
            )
        packets.append(header + records_bytes)
    return packets

# ─────────────────────────────────────────────
#  NetFlow v9 encoder
# ─────────────────────────────────────────────
# Template ID 256 — standard IPv4 flow template

NF9_TEMPLATE_ID  = 256
NF9_HEADER       = struct.Struct("!HHIIII")  # ver, count, uptime, epoch, seq, src_id
NF9_FLOWSET_HDR  = struct.Struct("!HH")      # flowset_id, length
NF9_TEMPLATE_HDR = struct.Struct("!HH")      # template_id, field_count

# Field type → (type_id, length_bytes)
NF9_FIELDS = [
    (8,  4),   # IPV4_SRC_ADDR
    (12, 4),   # IPV4_DST_ADDR
    (15, 4),   # IPV4_NEXT_HOP
    (10, 2),   # INPUT_SNMP
    (14, 2),   # OUTPUT_SNMP
    (2,  4),   # IN_PKTS
    (1,  4),   # IN_BYTES
    (22, 4),   # FIRST_SWITCHED
    (21, 4),   # LAST_SWITCHED
    (7,  2),   # L4_SRC_PORT
    (11, 2),   # L4_DST_PORT
    (6,  1),   # TCP_FLAGS
    (4,  1),   # PROTOCOL
    (5,  1),   # TOS
    (16, 2),   # SRC_AS
    (17, 2),   # DST_AS
    (9,  1),   # SRC_MASK
    (13, 1),   # DST_MASK
]

TEMPLATE_RECORD_LEN = sum(l for _, l in NF9_FIELDS)

_v9_seq = 0
_nf9_template_sent = False

def build_nf9_template_flowset():
    """Build a NetFlow v9 Template FlowSet."""
    tmpl = NF9_TEMPLATE_HDR.pack(NF9_TEMPLATE_ID, len(NF9_FIELDS))
    for ftype, flen in NF9_FIELDS:
        tmpl += struct.pack("!HH", ftype, flen)
    # FlowSet header: flowset_id=0 (template), length=4+len(tmpl)
    fs_len = 4 + len(tmpl)
    # Pad to 4-byte boundary
    if fs_len % 4:
        tmpl += b'\x00' * (4 - fs_len % 4)
        fs_len = 4 + len(tmpl)
    return NF9_FLOWSET_HDR.pack(0, fs_len) + tmpl

def build_nf9_data_flowset(flows, uptime_ms):
    """Build a NetFlow v9 Data FlowSet for given flows."""
    data = b""
    for f in flows:
        start_time = (uptime_ms - f["duration_ms"]) & 0xFFFFFFFF
        data += (
            ip_to_bytes(f["src_ip"]) +
            ip_to_bytes(f["dst_ip"]) +
            ip_to_bytes(f["next_hop"]) +
            struct.pack("!HH", f["in_iface"], f["out_iface"]) +
            struct.pack("!II", f["pkts"], f["octets"]) +
            struct.pack("!II", start_time, uptime_ms) +
            struct.pack("!HH", f["src_port"], f["dst_port"]) +
            struct.pack("!BBB", f["tcp_flags"], f["protocol"], f["tos"]) +
            struct.pack("!HH", f["src_as"], f["dst_as"]) +
            struct.pack("!BB", f["src_mask"], f["dst_mask"])
        )
    # FlowSet header: flowset_id = template_id, length = 4 + len(data)
    fs_len = 4 + len(data)
    if fs_len % 4:
        data += b'\x00' * (4 - fs_len % 4)
        fs_len = 4 + len(data)
    return NF9_FLOWSET_HDR.pack(NF9_TEMPLATE_ID, fs_len) + data

def build_netflow_v9(flows, force_template=False):
    global _v9_seq, _nf9_template_sent

    packets = []
    now       = int(time.time())
    uptime_ms = int(time.monotonic() * 1000) & 0xFFFFFFFF
    src_id    = ip_to_int(DEVICE_IP) & 0xFFFF

    # Send template every ~10 exports or on first call
    send_template = force_template or not _nf9_template_sent
    _nf9_template_sent = True

    for chunk_start in range(0, len(flows), 20):
        chunk = flows[chunk_start:chunk_start + 20]

        flowsets = b""
        count = 0

        if send_template and chunk_start == 0:
            tmpl_fs = build_nf9_template_flowset()
            flowsets += tmpl_fs
            count += 1

        data_fs = build_nf9_data_flowset(chunk, uptime_ms)
        flowsets += data_fs
        count += 1

        header = NF9_HEADER.pack(
            9,          # version
            count,
            uptime_ms,
            now,
            _v9_seq,
            src_id,
        )
        _v9_seq = (_v9_seq + len(chunk)) & 0xFFFFFFFF
        packets.append(header + flowsets)

    return packets

# ─────────────────────────────────────────────
#  Main export loop
# ─────────────────────────────────────────────

def main():
    log.info("=" * 60)
    log.info(f"NetFlow Simulator starting")
    log.info(f"  Device   : {DEVICE_NAME} ({DEVICE_IP})")
    log.info(f"  Version  : NetFlow v{NETFLOW_VERSION}")
    log.info(f"  Collector: {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    log.info(f"  Interval : {EXPORT_INTERVAL}s  |  Flows/burst: {FLOWS_PER_EXPORT}")
    log.info("=" * 60)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    export_count  = 0
    template_interval = 10   # re-send template every N exports (v9 only)

    # Pre-seed a few fixed internal subnets for this device
    internal_subnets = random.sample(SUBNETS, min(4, len(SUBNETS)))

    while True:
        export_count += 1
        flows = []

        # Mix of internal-to-internal, internal-to-external, external-to-internal
        for _ in range(FLOWS_PER_EXPORT):
            flow_type = random.choices(
                ["internal", "inbound", "outbound"],
                weights=[60, 20, 20]
            )[0]

            if flow_type == "internal":
                src_sub = random.choice(internal_subnets)
                dst_sub = random.choice(internal_subnets)
            elif flow_type == "inbound":
                src_sub = None    # random external
                dst_sub = random.choice(internal_subnets)
            else:
                src_sub = random.choice(internal_subnets)
                dst_sub = None    # random external

            flows.append(gen_flow_record(src_sub, dst_sub))

        # Encode
        if NETFLOW_VERSION == 5:
            packets = build_netflow_v5(flows)
        else:
            force_tmpl = (export_count % template_interval == 1)
            packets = build_netflow_v9(flows, force_template=force_tmpl)

        # Send
        total_bytes = 0
        for pkt in packets:
            try:
                sock.sendto(pkt, (COLLECTOR_HOST, COLLECTOR_PORT))
                total_bytes += len(pkt)
            except Exception as e:
                log.warning(f"Send error: {e}")

        log.info(
            f"[Export #{export_count}] Sent {len(flows)} flows in {len(packets)} "
            f"packet(s) ({total_bytes} bytes) → {COLLECTOR_HOST}:{COLLECTOR_PORT}"
        )

        if log.isEnabledFor(logging.DEBUG):
            for f in flows[:3]:
                log.debug(
                    f"  {f['src_ip']}:{f['src_port']} → {f['dst_ip']}:{f['dst_port']} "
                    f"proto={f['proto_name']} pkts={f['pkts']} bytes={f['octets']}"
                )

        time.sleep(EXPORT_INTERVAL)


if __name__ == "__main__":
    main()
