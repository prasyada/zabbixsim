#!/usr/bin/env python3
"""
Cisco Router Syslog Simulator
Emits realistic Cisco IOS-XE syslog messages over UDP (RFC 3164).

Covers routing-specific events:
  - OSPF neighbor state changes (full / exstart / loading / down)
  - BGP peer state changes (established / idle / connect)
  - Interface events (up/down, line protocol)
  - Routing table changes (OSPF/BGP route install/withdraw)
  - MPLS LDP neighbor events (router2 only)
  - CEF adjacency changes
  - NTP sync events
  - Management access (SSH login/logout)
  - High CPU / memory warnings
  - Switch connection events (CDP neighbor discovered/lost)

Environment variables:
  DEVICE_NAME       Router hostname         (default: ROUTER-01)
  DEVICE_IP         Router management IP    (default: 192.168.1.1)
  IOS_VERSION       IOS-XE version string   (default: 16.12.6)
  MPLS_ENABLED      true/false              (default: false)
  COLLECTOR_HOST    Syslog server IP        (default: 127.0.0.1)
  COLLECTOR_PORT    Syslog server UDP port  (default: 514)
  MIN_INTERVAL      Min seconds between msgs (default: 5)
  MAX_INTERVAL      Max seconds between msgs (default: 25)
  BURST_ENABLED     true/false              (default: true)
"""

import os
import sys
import time
import socket
import random
import logging
from datetime import datetime, timezone

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────
DEVICE_NAME    = os.getenv("DEVICE_NAME",    "ROUTER-01")
DEVICE_IP      = os.getenv("DEVICE_IP",      "192.168.1.1")
IOS_VERSION    = os.getenv("IOS_VERSION",    "16.12.6")
MPLS_ENABLED   = os.getenv("MPLS_ENABLED",   "false").lower() == "true"
COLLECTOR_HOST = os.getenv("COLLECTOR_HOST", "127.0.0.1")
COLLECTOR_PORT = int(os.getenv("COLLECTOR_PORT", "514"))
MIN_INTERVAL   = float(os.getenv("MIN_INTERVAL",   "5"))
MAX_INTERVAL   = float(os.getenv("MAX_INTERVAL",   "25"))
BURST_ENABLED  = os.getenv("BURST_ENABLED", "true").lower() == "true"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("router-syslog-sim")

# ─────────────────────────────────────────────
#  Syslog constants
# ─────────────────────────────────────────────
FAC_LOCAL6  = 22   # LOCAL6 for IOS-XE routers
FAC_LOCAL7  = 23   # Legacy LOCAL7

SEV_EMERGENCY = 0
SEV_ALERT     = 1
SEV_CRITICAL  = 2
SEV_ERROR     = 3
SEV_WARNING   = 4
SEV_NOTICE    = 5
SEV_INFO      = 6
SEV_DEBUG     = 7

FACILITY = FAC_LOCAL6

# ─────────────────────────────────────────────
#  Neighbor / topology data
# ─────────────────────────────────────────────
SWITCH_NEIGHBORS = [
    {"name": "CORE-SW-01", "ip": "192.168.1.10", "local_if": "GigabitEthernet0/0/0", "platform": "WS-C3850-48P"},
    {"name": "DIST-SW-01", "ip": "192.168.1.12", "local_if": "GigabitEthernet0/0/1", "platform": "WS-C4500X-16"},
]
PEER_ROUTER     = {"name": "ROUTER-02", "ip": "10.1.0.2",     "local_if": "GigabitEthernet0/0/3"}
WAN_PEER        = {"name": "ISP-GW",    "ip": "203.0.113.2",  "local_if": "GigabitEthernet0/0/2"}
OSPF_AREA       = "0.0.0.0"
BGP_AS_LOCAL    = 65001
BGP_AS_REMOTE   = 65000
INTERFACES      = [
    "GigabitEthernet0/0/0",
    "GigabitEthernet0/0/1",
    "GigabitEthernet0/0/2",
    "GigabitEthernet0/0/3",
    "Loopback0",
]
WAN_IF          = "GigabitEthernet0/0/2"

# ─────────────────────────────────────────────
#  Message templates
# ─────────────────────────────────────────────
def rand_switch():
    return random.choice(SWITCH_NEIGHBORS)

def rand_user():
    return random.choice(["netadmin", "noc-user", "monitor", "cisco", "admin"])

def rand_src_ip():
    return f"10.0.{random.randint(0,50)}.{random.randint(1,254)}"


MESSAGES = [
    # ── OSPF events ──────────────────────────────────────────────────
    (SEV_NOTICE, "OSPF-5-ADJCHG",
     lambda: f"Process 1, Nbr {random.choice([PEER_ROUTER['ip'], rand_switch()['ip']])} on {random.choice(INTERFACES[:-1])} from LOADING to FULL, Loading Done"),

    (SEV_WARNING, "OSPF-4-ADJCHG",
     lambda: f"Process 1, Nbr {random.choice([PEER_ROUTER['ip'], rand_switch()['ip']])} on {random.choice(INTERFACES[:-1])} from FULL to EXSTART, Seq Number Mismatch"),

    (SEV_NOTICE, "OSPF-5-ADJCHG",
     lambda: f"Process 1, Nbr {random.choice([PEER_ROUTER['ip'], rand_switch()['ip']])} on {random.choice(INTERFACES[:-1])} from EXSTART to EXCHANGE, Send DBD"),

    (SEV_INFO, "OSPF-6-LSAUPD",
     lambda: f"Process 1, received LSA type 1 from {random.choice([PEER_ROUTER['ip'], rand_switch()['ip']])} area {OSPF_AREA}"),

    (SEV_INFO, "OSPF-6-SUMMADD",
     lambda: f"Process 1, Summary LSA for 10.{random.randint(0,255)}.0.0/24 installed in area {OSPF_AREA}"),

    (SEV_WARNING, "OSPF-4-NONEIGHBOR",
     lambda: f"Process 1, Received unknown neighbor {rand_src_ip()} on {random.choice(INTERFACES[:-1])}"),

    # ── BGP events ───────────────────────────────────────────────────
    (SEV_NOTICE, "BGP-5-ADJCHANGE",
     lambda: f"neighbor {PEER_ROUTER['ip']} Up"),

    (SEV_WARNING, "BGP-5-ADJCHANGE",
     lambda: f"neighbor {PEER_ROUTER['ip']} Down BGP Notification received"),

    (SEV_NOTICE, "BGP-5-ADJCHANGE",
     lambda: f"neighbor 203.0.113.2 Up"),

    (SEV_WARNING, "BGP-5-ADJCHANGE",
     lambda: f"neighbor 203.0.113.2 Down Peer De-Configured"),

    (SEV_INFO, "BGP-6-RT_DOWNLOAD",
     lambda: f"{random.randint(1,850)} prefixes downloaded to routing table from peer {PEER_ROUTER['ip']}"),

    (SEV_INFO, "BGP-6-BESTPATH",
     lambda: f"Best path changed for prefix 10.{random.randint(0,255)}.{random.randint(0,255)}.0/24, old path: {PEER_ROUTER['ip']}, new path: 203.0.113.2"),

    (SEV_WARNING, "BGP-4-MAXPFX",
     lambda: f"No. of prefix received from 203.0.113.2 ({random.randint(800,900)}) exceeds limit ({850})"),

    # ── Interface events ─────────────────────────────────────────────
    (SEV_NOTICE, "LINEPROTO-5-UPDOWN",
     lambda: f"Line protocol on Interface {random.choice(INTERFACES)}, changed state to up"),

    (SEV_WARNING, "LINEPROTO-5-UPDOWN",
     lambda: f"Line protocol on Interface {WAN_IF}, changed state to down"),

    (SEV_NOTICE, "LINK-3-UPDOWN",
     lambda: f"Interface {random.choice(INTERFACES)}, changed state to up"),

    (SEV_WARNING, "LINK-3-UPDOWN",
     lambda: f"Interface {WAN_IF}, changed state to down"),

    (SEV_INFO, "IF-6-IFBWCHANGED",
     lambda: f"Interface {WAN_IF} bandwidth changed from 100000 to 1000000 kbps"),

    # ── Routing table ────────────────────────────────────────────────
    (SEV_INFO, "RT-6-ROUTEINSTALL",
     lambda: f"Route 10.{random.randint(0,255)}.{random.randint(0,10)}.0/24 [110/100] via {PEER_ROUTER['ip']} installed in routing table"),

    (SEV_WARNING, "RT-4-ROUTEREMOVE",
     lambda: f"Route 10.{random.randint(0,255)}.{random.randint(0,10)}.0/24 removed from routing table (OSPF)"),

    (SEV_INFO, "RT-6-BGPINSTALL",
     lambda: f"BGP: Installed route {rand_internet_pfx()} [200/0] via {PEER_ROUTER['ip']}"),

    # ── CEF ──────────────────────────────────────────────────────────
    (SEV_WARNING, "CEF-4-ADJCHANGE",
     lambda: f"CEF adjacency for {random.choice([PEER_ROUTER['ip'], rand_switch()['ip']])} changed state"),

    (SEV_INFO, "CEF-6-TABLEINIT",
     lambda: f"CEF IPv4 table initialized, {random.randint(500,5000)} prefixes installed"),

    # ── CDP (switch ↔ router connection events) ───────────────────────
    (SEV_INFO, "CDP-6-DUPLEX_MISMATCH",
     lambda: (lambda sw: f"duplex mismatch discovered on {sw['local_if']} (not full duplex), with {sw['name']} {sw['local_if'] if sw else 'GE0/0'} (full duplex)")(rand_switch())),

    (SEV_NOTICE, "CDP-5-NEIGHBOR",
     lambda: (lambda sw: f"New CDP neighbor: Device {sw['name']}, Interface {sw['local_if']}, address {sw['ip']}, platform {sw['platform']}")(rand_switch())),

    (SEV_WARNING, "CDP-4-NBRCHANGE",
     lambda: (lambda sw: f"Neighbor {sw['name']} on {sw['local_if']} removed from topology")(rand_switch())),

    # ── NTP ──────────────────────────────────────────────────────────
    (SEV_NOTICE, "NTP-5-PEERSYNC",
     lambda: f"Clock is synchronized, stratum 3, reference is {rand_switch()['ip']}"),

    (SEV_WARNING, "NTP-4-PEERNONSYNC",
     lambda: f"Peer {rand_switch()['ip']} is no longer synchronizing"),

    (SEV_INFO, "NTP-6-CLOCKADJ",
     lambda: f"Adjusting system clock by {random.choice(['+','-'])}{random.randint(1,500)} milliseconds"),

    # ── Management / auth ────────────────────────────────────────────
    (SEV_NOTICE, "SSH-5-SSH2_SESSION",
     lambda: f"SSH2 Session request from {rand_src_ip()} (tty = 2) using crypto cipher 'aes256-ctr', hmac 'hmac-sha2-256' Succeeded"),

    (SEV_NOTICE, "SYS-5-CONFIG_I",
     lambda: f"Configured from console by {rand_user()} on vty0 ({rand_src_ip()})"),

    (SEV_WARNING, "AAA-3-ACCT_LOW_MEM",
     lambda: f"AAA accounting queue is full. Dropping accounting record for user {rand_user()} ({rand_src_ip()})"),

    (SEV_INFO, "SYS-6-LOGOUT",
     lambda: f"User {rand_user()} has exited tty session 2({rand_src_ip()})"),

    (SEV_WARNING, "SEC_LOGIN-4-LOGIN_FAILED",
     lambda: f"Login failed [user: {rand_user()}] [Source: {rand_src_ip()}] [localport: 22] [Reason: Login Authentication Failed]"),

    # ── System / resource ────────────────────────────────────────────
    (SEV_WARNING, "SYS-4-CONFIG_RESOLVE_FAILURE",
     lambda: f"Failed to resolve hostname 'tftp-server.internal'"),

    (SEV_NOTICE, "SYS-5-RELOAD",
     lambda: f"Reload requested by {rand_user()}. Reload Reason: Reload Command."),

    (SEV_WARNING, "CPUHOG-4-DETECT",
     lambda: f"Task is running in the foreground for more than {random.randint(500,2000)} msecs, process = IP Input, pid = {random.randint(10,200)}"),

    (SEV_WARNING, "SYS-4-MEMLOW",
     lambda: f"Memory low, pool Processor Free = {random.randint(512, 4096)}K"),

    (SEV_NOTICE, "SYS-5-RESTART",
     lambda: f"System restarted -- Cisco IOS XE Software, Version {IOS_VERSION}, RELEASE SOFTWARE (fc2)"),

    (SEV_INFO, "SYS-6-CLOCKUPDATE",
     lambda: f"System clock has been updated from {rand_src_ip()}, configured from console by {rand_user()}"),
]

# Separate MPLS messages only added when MPLS_ENABLED=true
MPLS_MESSAGES = [
    (SEV_NOTICE, "LDP-5-NBRCHG",
     lambda: f"LDP Neighbor {PEER_ROUTER['ip']}:0 is UP"),

    (SEV_WARNING, "LDP-5-NBRCHG",
     lambda: f"LDP Neighbor {PEER_ROUTER['ip']}:0 is DOWN : Session Reset"),

    (SEV_INFO, "LDP-6-LBLBND",
     lambda: f"LDP label binding: prefix 10.0.{random.randint(0,10)}.0/24 local label {random.randint(100,800)} remote {random.randint(100,800)}"),

    (SEV_INFO, "MPLS-6-XCON",
     lambda: f"MPLS cross-connect: in-label {random.randint(100,400)} out-label {random.randint(200,500)} via {PEER_ROUTER['ip']}"),
]

if MPLS_ENABLED:
    MESSAGES.extend(MPLS_MESSAGES)


def rand_internet_pfx():
    return f"{random.randint(1,223)}.{random.randint(0,255)}.0.0/{random.choice([16,17,18,19,20,21,22,23,24])}"


# ─────────────────────────────────────────────
#  Syslog formatting
# ─────────────────────────────────────────────
def make_pri(facility, severity):
    return (facility * 8) + severity


def format_rfc3164(severity, mnemonic, body):
    """Format a Cisco IOS-XE syslog message (RFC 3164 style)."""
    pri      = make_pri(FACILITY, severity)
    now      = datetime.now()
    ts       = now.strftime("%b %d %H:%M:%S").replace(" 0", "  ")
    facility_name = mnemonic.split("-")[0]
    sev_code  = mnemonic.split("-")[1] if "-" in mnemonic else str(severity)
    msg_name  = "-".join(mnemonic.split("-")[2:]) if mnemonic.count("-") >= 2 else mnemonic
    cisco_tag = f"%{mnemonic}: {body}"
    return f"<{pri}>{ts} {DEVICE_NAME} : {cisco_tag}"


def send_syslog(sock, message):
    raw = message.encode("utf-8", errors="replace")
    sock.sendto(raw, (COLLECTOR_HOST, COLLECTOR_PORT))
    log.info(f"[MSG] {message[:140]}")


# ─────────────────────────────────────────────
#  Burst scenarios
# ─────────────────────────────────────────────
def burst_ospf_flap(sock):
    """Simulate OSPF neighbor going down and coming back up."""
    nbr_ip = random.choice([PEER_ROUTER["ip"], rand_switch()["ip"]])
    iface  = random.choice(INTERFACES[:-1])
    log.info(f"[BURST] OSPF neighbor flap on {nbr_ip}")
    events = [
        (SEV_WARNING, "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from FULL to DOWN, Neighbor Down: Dead timer expired"),
        (SEV_WARNING, "LINEPROTO-5-UPDOWN", f"Line protocol on Interface {iface}, changed state to down"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from DOWN to INIT, 1-Way Received"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from INIT to 2WAY, 2-Way Received"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from 2WAY to EXSTART, AdjOK?"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from EXSTART to EXCHANGE, Send DBD"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from EXCHANGE to LOADING, Exchange Done"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",  f"Process 1, Nbr {nbr_ip} on {iface} from LOADING to FULL, Loading Done"),
        (SEV_NOTICE,  "LINEPROTO-5-UPDOWN", f"Line protocol on Interface {iface}, changed state to up"),
    ]
    for sev, mnem, body in events:
        send_syslog(sock, format_rfc3164(sev, mnem, body))
        time.sleep(random.uniform(0.3, 1.2))


def burst_bgp_reset(sock):
    """Simulate BGP peer going down and re-establishing."""
    peer_ip = random.choice([PEER_ROUTER["ip"], "203.0.113.2"])
    log.info(f"[BURST] BGP session reset with {peer_ip}")
    events = [
        (SEV_WARNING, "BGP-5-ADJCHANGE",  f"neighbor {peer_ip} Down BGP Notification received"),
        (SEV_WARNING, "BGP-4-MAXPFX",     f"No. of prefix received from {peer_ip} ({random.randint(800,850)}) exceeds limit (850)"),
        (SEV_INFO,    "BGP-6-RT_DOWNLOAD",f"Routes withdrawn from routing table, peer {peer_ip}"),
        (SEV_NOTICE,  "BGP-5-ADJCHANGE",  f"neighbor {peer_ip} Up"),
        (SEV_INFO,    "BGP-6-RT_DOWNLOAD",f"{random.randint(400,850)} prefixes downloaded to routing table from peer {peer_ip}"),
    ]
    for sev, mnem, body in events:
        send_syslog(sock, format_rfc3164(sev, mnem, body))
        time.sleep(random.uniform(0.5, 2.0))


def burst_wan_flap(sock):
    """Simulate WAN interface going down (carrier loss) and recovery."""
    log.info("[BURST] WAN interface flap")
    events = [
        (SEV_ERROR,   "LINK-3-UPDOWN",        f"Interface {WAN_IF}, changed state to down"),
        (SEV_ERROR,   "LINEPROTO-5-UPDOWN",   f"Line protocol on Interface {WAN_IF}, changed state to down"),
        (SEV_WARNING, "BGP-5-ADJCHANGE",       "neighbor 203.0.113.2 Down Interface flap"),
        (SEV_WARNING, "RT-4-ROUTEREMOVE",      f"Default route 0.0.0.0/0 removed from routing table"),
        (SEV_WARNING, "TRACK-6-STATE",         f"1 ip route 0.0.0.0/0 reachability Down->Up"),
        (SEV_NOTICE,  "LINK-3-UPDOWN",         f"Interface {WAN_IF}, changed state to up"),
        (SEV_NOTICE,  "LINEPROTO-5-UPDOWN",   f"Line protocol on Interface {WAN_IF}, changed state to up"),
        (SEV_NOTICE,  "BGP-5-ADJCHANGE",       "neighbor 203.0.113.2 Up"),
        (SEV_INFO,    "BGP-6-RT_DOWNLOAD",     f"{random.randint(300,850)} prefixes restored from peer 203.0.113.2"),
    ]
    for sev, mnem, body in events:
        send_syslog(sock, format_rfc3164(sev, mnem, body))
        time.sleep(random.uniform(0.4, 1.5))


def burst_switch_cdp_reconnect(sock):
    """Simulate a switch re-connecting (CDP neighbor comes back)."""
    sw = rand_switch()
    log.info(f"[BURST] Switch {sw['name']} CDP reconnect on {sw['local_if']}")
    events = [
        (SEV_WARNING, "CDP-4-NBRCHANGE",  f"Neighbor {sw['name']} on {sw['local_if']} removed from topology"),
        (SEV_WARNING, "LINK-3-UPDOWN",    f"Interface {sw['local_if']}, changed state to down"),
        (SEV_NOTICE,  "LINK-3-UPDOWN",    f"Interface {sw['local_if']}, changed state to up"),
        (SEV_NOTICE,  "CDP-5-NEIGHBOR",   f"New CDP neighbor: Device {sw['name']}, Interface {sw['local_if']}, address {sw['ip']}, platform {sw['platform']}"),
        (SEV_NOTICE,  "OSPF-5-ADJCHG",    f"Process 1, Nbr {sw['ip']} on {sw['local_if']} from LOADING to FULL, Loading Done"),
    ]
    for sev, mnem, body in events:
        send_syslog(sock, format_rfc3164(sev, mnem, body))
        time.sleep(random.uniform(0.3, 1.0))


BURSTS = [burst_ospf_flap, burst_bgp_reset, burst_wan_flap, burst_switch_cdp_reconnect]


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────
def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    log.info("=" * 60)
    log.info("  Cisco Router IOS-XE Syslog Simulator")
    log.info(f"  Device    : {DEVICE_NAME}  ({DEVICE_IP})")
    log.info(f"  IOS-XE    : {IOS_VERSION}")
    log.info(f"  MPLS      : {'enabled' if MPLS_ENABLED else 'disabled'}")
    log.info(f"  Collector : {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    log.info(f"  Interval  : {MIN_INTERVAL}–{MAX_INTERVAL}s")
    log.info("=" * 60)

    # Startup splash messages
    for sev, msg in [
        (SEV_NOTICE, f"Cisco IOS XE Software, Version {IOS_VERSION}, RELEASE SOFTWARE (fc2)"),
        (SEV_NOTICE, f"Router uptime is {random.randint(1,700)} days"),
        (SEV_NOTICE, f"System returned to ROM by reload at {random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}"),
        (SEV_INFO,   f"OSPF: Process 1, Router-ID {DEVICE_IP} started"),
        (SEV_INFO,   f"BGP: Router-ID {DEVICE_IP}, Local AS {BGP_AS_LOCAL}"),
    ]:
        send_syslog(sock, format_rfc3164(sev, "SYS-5-RESTART", msg))
        time.sleep(0.3)

    msg_count = 0
    while True:
        # Occasional burst (3% probability)
        if BURST_ENABLED and random.random() < 0.03:
            fn = random.choice(BURSTS)
            fn(sock)

        sev, mnemonic, body_fn = random.choice(MESSAGES)
        try:
            body = body_fn()
        except Exception:
            body = "event occurred"

        msg = format_rfc3164(sev, mnemonic, body)
        try:
            send_syslog(sock, msg)
            msg_count += 1
        except Exception as e:
            log.warning(f"Send failed: {e}")

        time.sleep(random.uniform(MIN_INTERVAL, MAX_INTERVAL))


if __name__ == "__main__":
    main()
