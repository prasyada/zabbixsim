#!/usr/bin/env python3
"""
F5 BIG-IP LTM NetFlow v9 / IPFIX Simulator
Emits realistic NetFlow v9 UDP datagrams mimicking an F5 BIG-IP LTM appliance.

F5-specific traffic model:
  - Client-side flows:  external clients → virtual server VIPs
  - Server-side flows:  BIG-IP SNAT addr → pool members (TCP splicing)
  - Health monitor flows: BIG-IP → pool members (HTTP HEAD / TCP SYN)
  - iRule-rejected flows: 403/reset to clients
  - SSL offload indicator: src_port=443 dst=pool member (decrypted)

Environment variables:
  DEVICE_NAME         BIG-IP hostname             (default: BIGIP-LTM-01)
  DEVICE_IP           Management IP               (default: 192.168.1.54)
  SELF_EXT_IP         External self-IP (VIP side) (default: 203.0.113.30)
  SNAT_POOL_PREFIX    SNAT translated prefix      (default: 10.30.10)
  POOL_MEMBER_PREFIX  Backend pool member prefix  (default: 10.30.10)
  COLLECTOR_HOST      NetFlow collector IP        (default: 127.0.0.1)
  COLLECTOR_PORT      Collector UDP port          (default: 2055)
  EXPORT_INTERVAL     Seconds between exports     (default: 30)
  FLOWS_PER_EXPORT    Flows per export burst      (default: 30)
  LOG_LEVEL           debug/info/warning          (default: info)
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
DEVICE_NAME         = os.getenv("DEVICE_NAME",          "BIGIP-LTM-01")
DEVICE_IP           = os.getenv("DEVICE_IP",            "192.168.1.54")
SELF_EXT_IP         = os.getenv("SELF_EXT_IP",          "203.0.113.30")
SNAT_POOL_PREFIX    = os.getenv("SNAT_POOL_PREFIX",     "10.30.10")
POOL_MEMBER_PREFIX  = os.getenv("POOL_MEMBER_PREFIX",   "10.30.10")
COLLECTOR_HOST      = os.getenv("COLLECTOR_HOST",       "127.0.0.1")
COLLECTOR_PORT      = int(os.getenv("COLLECTOR_PORT",   "2055"))
EXPORT_INTERVAL     = int(os.getenv("EXPORT_INTERVAL",  "30"))
FLOWS_PER_EXPORT    = int(os.getenv("FLOWS_PER_EXPORT", "30"))
LOG_LEVEL           = os.getenv("LOG_LEVEL",            "info").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("f5-bigip-netflow-sim")

# ─────────────────────────────────────────────
#  F5 LTM traffic model
# ─────────────────────────────────────────────
# VIPs served by this BIG-IP
VIPS = ["203.0.113.100", "203.0.113.101", "203.0.113.102"]
VIPS_PORTS = {
    "203.0.113.100": [80, 443],
    "203.0.113.101": [8443, 9090],
    "203.0.113.102": [443],
}
POOL_MEMBERS = [f"{POOL_MEMBER_PREFIX}.{i}" for i in range(11, 45)]
SNAT_ADDRS   = [f"{SNAT_POOL_PREFIX}.{i}" for i in range(200, 210)]  # SNAT pool

OUTSIDE_CLIENTS = (
    [f"203.0.113.{i}"  for i in range(1,   50)] +
    [f"198.51.100.{i}" for i in range(1,   80)] +
    [f"72.14.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(40)] +
    [f"8.8.{random.randint(1,9)}.{random.randint(1,254)}" for _ in range(20)]
)

# F5 ifIndex (TMM interfaces)
IF_EXTERNAL  = 1   # 1.1 (external)
IF_INTERNAL  = 2   # 1.2 (internal)
IF_MGMT      = 3   # mgmt

def rand_client():      return random.choice(OUTSIDE_CLIENTS)
def rand_pool_member(): return random.choice(POOL_MEMBERS)
def rand_vip():         return random.choice(VIPS)
def rand_snat():        return random.choice(SNAT_ADDRS)
def rand_eport():       return random.randint(1024, 65535)

# ─────────────────────────────────────────────
#  IP utilities
# ─────────────────────────────────────────────
def ip_to_bytes(ip_str: str) -> bytes:
    try:
        parts = ip_str.split(".")
        return struct.pack("!BBBB", int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]))
    except Exception:
        return b"\x00\x00\x00\x00"

# ─────────────────────────────────────────────
#  NetFlow v9 builder
# ─────────────────────────────────────────────
# Template ID 257 — F5 LTM flow record (client-side)
# Template ID 258 — F5 LTM server-side (SNAT) flow record
TEMPLATE_CLIENT = 257
TEMPLATE_SERVER = 258

# Field IDs (IANA IPFIX / NetFlow v9)
NF_IN_BYTES        = 1
NF_IN_PKTS         = 2
NF_PROTOCOL        = 4
NF_SRC_TOS         = 5
NF_TCP_FLAGS       = 6
NF_L4_SRC_PORT     = 7
NF_IPV4_SRC_ADDR   = 8
NF_INPUT_SNMP      = 10
NF_L4_DST_PORT     = 11
NF_IPV4_DST_ADDR   = 12
NF_OUTPUT_SNMP     = 14
NF_LAST_SWITCHED   = 21
NF_FIRST_SWITCHED  = 22
NF_OUT_BYTES       = 23
NF_OUT_PKTS        = 24
NF_IPV4_NEXT_HOP   = 15
NF_SRC_AS          = 16
NF_DST_AS          = 17
NF_DIRECTION       = 61   # 0=ingress, 1=egress
NF_FORWARDING_STATUS = 89 # 64=forwarded, 128=dropped, 192=consumed


def _nf9_template_flowset(template_id: int, fields: list) -> bytes:
    """Build a NetFlow v9 template FlowSet."""
    # FlowSet header: FlowSet ID=0, length
    field_bytes = b""
    for (field_type, field_length) in fields:
        field_bytes += struct.pack("!HH", field_type, field_length)
    # Template record: template_id(2) + field_count(2) + fields
    template_record = struct.pack("!HH", template_id, len(fields)) + field_bytes
    fs_length = 4 + len(template_record)   # FlowSet ID(2) + Length(2) + record
    return struct.pack("!HH", 0, fs_length) + template_record


def _nf9_data_flowset(template_id: int, records: list) -> bytes:
    """Build a NetFlow v9 data FlowSet."""
    record_bytes = b"".join(records)
    # Pad to 4-byte boundary
    pad = (4 - len(record_bytes) % 4) % 4
    record_bytes += b"\x00" * pad
    fs_length = 4 + len(record_bytes)
    return struct.pack("!HH", template_id, fs_length) + record_bytes


def _nf9_header(count: int, uptime_ms: int, epoch: int, seq: int, source_id: int) -> bytes:
    return struct.pack("!HHIIII", 9, count, uptime_ms, epoch, seq, source_id)


# Template field definitions
CLIENT_FIELDS = [
    (NF_IPV4_SRC_ADDR, 4),   # client IP
    (NF_IPV4_DST_ADDR, 4),   # VIP
    (NF_L4_SRC_PORT,   2),   # client ephemeral port
    (NF_L4_DST_PORT,   2),   # VIP port (80/443)
    (NF_PROTOCOL,      1),   # TCP=6
    (NF_TCP_FLAGS,     1),
    (NF_IN_BYTES,      4),
    (NF_IN_PKTS,       4),
    (NF_OUT_BYTES,     4),
    (NF_OUT_PKTS,      4),
    (NF_FIRST_SWITCHED, 4),
    (NF_LAST_SWITCHED,  4),
    (NF_INPUT_SNMP,    2),   # IF_EXTERNAL
    (NF_OUTPUT_SNMP,   2),   # IF_INTERNAL
    (NF_FORWARDING_STATUS, 1),
]

SERVER_FIELDS = [
    (NF_IPV4_SRC_ADDR, 4),   # SNAT addr
    (NF_IPV4_DST_ADDR, 4),   # pool member IP
    (NF_L4_SRC_PORT,   2),   # SNAT ephemeral
    (NF_L4_DST_PORT,   2),   # pool member port (80/443/8443)
    (NF_PROTOCOL,      1),
    (NF_TCP_FLAGS,     1),
    (NF_IN_BYTES,      4),
    (NF_IN_PKTS,       4),
    (NF_OUT_BYTES,     4),
    (NF_OUT_PKTS,      4),
    (NF_FIRST_SWITCHED, 4),
    (NF_LAST_SWITCHED,  4),
    (NF_INPUT_SNMP,    2),   # IF_INTERNAL
    (NF_OUTPUT_SNMP,   2),   # IF_INTERNAL
    (NF_FORWARDING_STATUS, 1),
]


class NF9Sender:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.seq          = 0
        self.uptime_start = time.time()
        self.template_sent = False
        # Source ID mimics the F5 TMM0 (0x00000001)
        self.source_id = 1

    def _uptime_ms(self) -> int:
        return int((time.time() - self.uptime_start) * 1000) & 0xFFFFFFFF

    def _send(self, data: bytes):
        try:
            self.sock.sendto(data, (COLLECTOR_HOST, COLLECTOR_PORT))
        except Exception as exc:
            log.warning("Send error: %s", exc)

    def send_templates(self):
        """Send both client-side and server-side template FlowSets."""
        ts_client = _nf9_template_flowset(TEMPLATE_CLIENT, CLIENT_FIELDS)
        ts_server = _nf9_template_flowset(TEMPLATE_SERVER, SERVER_FIELDS)
        payload   = ts_client + ts_server
        self.seq += 1
        header = _nf9_header(2, self._uptime_ms(), int(time.time()), self.seq, self.source_id)
        self._send(header + payload)
        log.info("Templates sent (template IDs %d, %d)", TEMPLATE_CLIENT, TEMPLATE_SERVER)
        self.template_sent = True

    def _client_record(self) -> bytes:
        """Single client-side (external→VIP) flow record."""
        vip      = rand_vip()
        vip_port = random.choice(VIPS_PORTS.get(vip, [443]))
        uptime     = self._uptime_ms()
        duration   = random.randint(1, min(30, max(1, uptime // 1000)))
        # Asymmetric: download >> upload  (capped to uint32 max)
        bytes_in   = random.randint(500, 8000)
        bytes_out  = random.randint(4000, 400_000)
        pkts_in    = max(1, bytes_in // 700)
        pkts_out   = max(1, bytes_out // 1400)
        first      = max(0, uptime - duration * 1000)
        last       = max(first, uptime - random.randint(0, 500))
        return struct.pack(
            "!4s4sHHBBIIIIIIHHB",
            ip_to_bytes(rand_client()),
            ip_to_bytes(vip),
            rand_eport(),
            vip_port,
            6,            # TCP
            0x18,         # ACK+PSH
            bytes_in, pkts_in, bytes_out, pkts_out,
            first, last,
            IF_EXTERNAL, IF_INTERNAL,
            64,           # forwarding_status=forwarded
        )

    def _server_record(self) -> bytes:
        """Single server-side (SNAT→pool member) flow record."""
        member    = rand_pool_member()
        snat_addr = rand_snat()
        mem_port  = random.choice([80, 443, 8443, 9090, 3306])
        uptime    = self._uptime_ms()
        duration  = random.randint(1, min(30, max(1, uptime // 1000)))
        bytes_in   = random.randint(4000, 400_000)
        bytes_out  = random.randint(500, 8000)
        pkts_in    = max(1, bytes_in // 1400)
        pkts_out   = max(1, bytes_out // 700)
        first      = max(0, uptime - duration * 1000)
        last       = max(first, uptime - random.randint(0, 500))
        return struct.pack(
            "!4s4sHHBBIIIIIIHHB",
            ip_to_bytes(snat_addr),
            ip_to_bytes(member),
            rand_eport(),
            mem_port,
            6,
            0x18,
            bytes_in, pkts_in, bytes_out, pkts_out,
            first, last,
            IF_INTERNAL, IF_INTERNAL,
            64,
        )

    def _health_monitor_record(self) -> bytes:
        """F5 health monitor probe: BIG-IP self-IP → pool member HTTP HEAD / TCP SYN."""
        member   = rand_pool_member()
        mon_port = random.choice([80, 443, 8443])
        uptime   = self._uptime_ms()
        first    = max(0, uptime - 500)
        last     = max(first, uptime)
        return struct.pack(
            "!4s4sHHBBIIIIIIHHB",
            ip_to_bytes(SELF_EXT_IP),
            ip_to_bytes(member),
            rand_eport(),
            mon_port,
            6,
            0x02,   # SYN only (health probe)
            64, 1, 40, 1,
            first, last,
            IF_INTERNAL, IF_INTERNAL,
            64,
        )

    def _rejected_record(self) -> bytes:
        """iRule-rejected client flow (TCP RST / 403 response)."""
        vip    = rand_vip()
        uptime = self._uptime_ms()
        first  = max(0, uptime - 200)
        last   = max(first, uptime)
        return struct.pack(
            "!4s4sHHBBIIIIIIHHB",
            ip_to_bytes(rand_client()),
            ip_to_bytes(vip),
            rand_eport(),
            443,
            6,
            0x04,   # RST
            200, 1, 60, 1,
            first, last,
            IF_EXTERNAL, IF_EXTERNAL,
            128,    # forwarding_status=dropped
        )

    def export_burst(self):
        """Export one burst of mixed client/server/monitor flows."""
        if not self.template_sent:
            self.send_templates()

        # Compose mixed flow records
        n_client  = max(1, int(FLOWS_PER_EXPORT * 0.45))
        n_server  = max(1, int(FLOWS_PER_EXPORT * 0.40))
        n_monitor = max(1, int(FLOWS_PER_EXPORT * 0.10))
        n_reject  = max(1, int(FLOWS_PER_EXPORT * 0.05))

        client_records  = [self._client_record()         for _ in range(n_client)]
        server_records  = [self._server_record()         for _ in range(n_server)]
        monitor_records = [self._health_monitor_record() for _ in range(n_monitor)]
        reject_records  = [self._rejected_record()       for _ in range(n_reject)]

        # Pack into FlowSets
        fs_client  = _nf9_data_flowset(TEMPLATE_CLIENT, client_records + reject_records)
        fs_server  = _nf9_data_flowset(TEMPLATE_SERVER, server_records + monitor_records)
        payload    = fs_client + fs_server

        self.seq += 1
        total_flows = n_client + n_server + n_monitor + n_reject
        header = _nf9_header(
            total_flows, self._uptime_ms(), int(time.time()), self.seq, self.source_id
        )
        self._send(header + payload)
        log.info(
            "[%s] Exported %d flows → %s:%d  (seq=%d  client=%d  server=%d  monitor=%d  reject=%d)",
            DEVICE_NAME, total_flows, COLLECTOR_HOST, COLLECTOR_PORT,
            self.seq, n_client, n_server, n_monitor, n_reject
        )


def main():
    log.info("F5 BIG-IP LTM NetFlow v9 Simulator starting — device=%s  src=%s",
             DEVICE_NAME, DEVICE_IP)
    log.info("Collector: %s:%d   interval=%ds  flows_per_export=%d",
             COLLECTOR_HOST, COLLECTOR_PORT, EXPORT_INTERVAL, FLOWS_PER_EXPORT)

    sender = NF9Sender()

    # Send templates on startup and every 10 intervals
    template_interval = 10
    tick = 0

    while True:
        if tick % template_interval == 0:
            sender.send_templates()
        sender.export_burst()
        tick += 1
        time.sleep(EXPORT_INTERVAL)


if __name__ == "__main__":
    main()
