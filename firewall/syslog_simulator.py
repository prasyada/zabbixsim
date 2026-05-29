#!/usr/bin/env python3
"""
Cisco ASA Firewall Syslog Simulator
Emits realistic Cisco ASA syslog messages over UDP (RFC 3164 / RFC 5424).

Environment variables:
  DEVICE_NAME       ASA hostname               (default: ASA-FW-01)
  DEVICE_IP         Management IP              (default: 192.168.1.20)
  ASA_VERSION       ASA software version       (default: 9.16(4)27)
  FAILOVER_ROLE     primary / secondary        (default: primary)
  SYSLOG_VERSION    3164 or 5424               (default: 3164)
  COLLECTOR_HOST    Syslog server IP           (default: 127.0.0.1)
  COLLECTOR_PORT    Syslog UDP port            (default: 514)
  MIN_INTERVAL      Minimum seconds/message    (default: 3)
  MAX_INTERVAL      Maximum seconds/message    (default: 20)
  BURST_ENABLED     Occasional attack bursts   (default: true)

Traffic log coverage (ASA message IDs):
  PERMIT logs  → 106015 (permit by ACL), 302013/302015/302020 (conn built)
  DENY logs    → 106001 (implicit deny), 106006 (implicit deny inbound),
                 106014 (ICMP deny), 106021 (uRPF/spoofed src deny),
                 106023 (explicit ACL deny), 106100 (ACL hit with count)
  All deny/permit messages use the real ACL names defined in ACL_DEFINITIONS.
"""

import os
import sys
import time
import socket
import random
import logging
from datetime import datetime, timezone

# ─────────────────────────────────────────────
#  Configuration
# ─────────────────────────────────────────────
DEVICE_NAME    = os.getenv("DEVICE_NAME",    "ASA-FW-01")
DEVICE_IP      = os.getenv("DEVICE_IP",      "192.168.1.20")
ASA_VERSION    = os.getenv("ASA_VERSION",    "9.16(4)27")
FAILOVER_ROLE  = os.getenv("FAILOVER_ROLE",  "primary")
SYSLOG_VERSION = int(os.getenv("SYSLOG_VERSION", "3164"))
COLLECTOR_HOST = os.getenv("COLLECTOR_HOST", "127.0.0.1")
COLLECTOR_PORT = int(os.getenv("COLLECTOR_PORT", "514"))
MIN_INTERVAL   = float(os.getenv("MIN_INTERVAL",  "3"))
MAX_INTERVAL   = float(os.getenv("MAX_INTERVAL", "20"))
BURST_ENABLED  = os.getenv("BURST_ENABLED", "true").lower() == "true"
LOG_LEVEL      = os.getenv("LOG_LEVEL", "info").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("asa-syslog-sim")

# ─────────────────────────────────────────────
#  Syslog constants
# ─────────────────────────────────────────────
FAC_LOCAL4 = 20   # Cisco ASA uses LOCAL4 (facility 20) by default

SEV_EMERGENCY = 0
SEV_ALERT     = 1
SEV_CRITICAL  = 2
SEV_ERROR     = 3
SEV_WARNING   = 4
SEV_NOTICE    = 5
SEV_INFO      = 6
SEV_DEBUG     = 7

def pri(facility, severity):
    return facility * 8 + severity

# ─────────────────────────────────────────────
#  Data pools
# ─────────────────────────────────────────────
INSIDE_NETS  = [f"10.10.{random.randint(0,20)}.{random.randint(1,254)}" for _ in range(30)]
DMZ_NETS     = [f"172.16.50.{random.randint(1,254)}" for _ in range(15)]
OUTSIDE_IPS  = [f"203.0.113.{random.randint(1,254)}" for _ in range(20)] + \
               [f"198.51.100.{random.randint(1,254)}" for _ in range(15)]
BAD_IPS      = [f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(40)]
INSIDE_USERS = ["jsmith", "mjones", "admin", "bwilliams", "ataylor", "vpn-user", "service-acct"]
OUTSIDE_REAL = [f"203.0.113.{random.randint(1,254)}" for _ in range(20)]

INTERFACES_OUTSIDE = ["outside", "GigabitEthernet0/0"]
INTERFACES_INSIDE  = ["inside",  "GigabitEthernet0/1"]
INTERFACES_DMZ     = ["dmz",     "GigabitEthernet0/2"]
INTERFACES_MGMT    = ["mgmt",    "GigabitEthernet0/3"]

def rand_outside():  return random.choice(OUTSIDE_IPS)
def rand_bad_ip():   return random.choice(BAD_IPS)
def rand_inside():   return random.choice(INSIDE_NETS)
def rand_dmz():      return random.choice(DMZ_NETS)
def rand_user():     return random.choice(INSIDE_USERS)
def rand_port():     return random.randint(1024, 65535)
def rand_xlate_id(): return random.randint(100000, 999999)

VPNGROUPS = ["CORP-VPN", "REMOTE-USERS", "PARTNER-ACCESS", "SITE2SITE-BR1"]
ACLNAMES  = ["OUTSIDE-IN", "DMZ-IN", "INSIDE-OUT", "ACL-BLOCK-THREATS", "ACL-PERMIT-WEB"]

# ─────────────────────────────────────────────
#  ACL definitions — mirrors generate_firewall_snmprec.py
#  Each entry: (acl_name, interface, direction, action, proto, src_net, dst_net, dst_port, description)
#  Used to emit correlated 106015 (permit) and 106023/106001 (deny) log messages.
# ─────────────────────────────────────────────
ACL_DEFINITIONS = {
    "OUTSIDE-IN": [
        # (seq, action, proto, src_iface, dst_iface, dst_port, description)
        (10,  "permit", "tcp",  "outside", "inside",  443,  "Allow HTTPS inbound to inside"),
        (20,  "permit", "tcp",  "outside", "inside",  80,   "Allow HTTP inbound to inside"),
        (30,  "permit", "tcp",  "outside", "dmz",     443,  "Allow HTTPS inbound to DMZ"),
        (40,  "permit", "tcp",  "outside", "dmz",     25,   "Allow SMTP inbound to DMZ mail"),
        (50,  "permit", "udp",  "outside", "inside",  53,   "Allow DNS responses"),
        (60,  "permit", "icmp", "outside", "inside",  0,    "Allow ICMP echo-reply"),
        (70,  "permit", "esp",  "outside", "outside", 0,    "Allow IPSec ESP inbound"),
        (80,  "permit", "udp",  "outside", "outside", 500,  "Allow IKE inbound"),
        (90,  "permit", "udp",  "outside", "outside", 4500, "Allow IKE NAT-T inbound"),
        (100, "deny",   "tcp",  "outside", "any",     23,   "Block Telnet"),
        (110, "deny",   "tcp",  "outside", "any",     21,   "Block FTP"),
        (120, "deny",   "ip",   "outside", "any",     0,    "Block RFC1918 spoofed src"),
        (150, "deny",   "ip",   "outside", "any",     0,    "Implicit deny all"),
    ],
    "INSIDE-OUT": [
        (10,  "permit", "ip",   "inside",  "outside", 0,    "Allow all inside to outside"),
        (20,  "permit", "tcp",  "inside",  "dmz",     0,    "Allow inside to DMZ"),
        (30,  "deny",   "tcp",  "inside",  "dmz",     22,   "Block SSH inside to DMZ"),
        (40,  "deny",   "ip",   "inside",  "any",     0,    "Implicit deny all"),
    ],
    "DMZ-IN": [
        (10,  "permit", "tcp",  "dmz",    "inside",   1433, "Allow SQL from DMZ to inside DB"),
        (20,  "permit", "udp",  "dmz",    "outside",  53,   "Allow DNS from DMZ"),
        (30,  "permit", "tcp",  "dmz",    "outside",  443,  "Allow DMZ HTTPS outbound"),
        (40,  "deny",   "ip",   "dmz",    "inside",   0,    "Block all other DMZ to inside"),
        (50,  "deny",   "ip",   "dmz",    "any",      0,    "Implicit deny all"),
    ],
    "VOICE-DMZ-IN": [
        (10,  "permit", "udp",  "voice-dmz", "outside", 5060,  "Allow SIP outbound"),
        (20,  "permit", "udp",  "voice-dmz", "outside", 10000, "Allow RTP media outbound"),
        (30,  "deny",   "ip",   "voice-dmz", "any",     0,     "Implicit deny all"),
    ],
}

# Weighted list of (acl_name, rule_entry) tuples — permit rules weighted higher than deny
_PERMIT_RULES = [
    (acl, r) for acl, rules in ACL_DEFINITIONS.items() for r in rules if r[1] == "permit"
]
_DENY_RULES = [
    (acl, r) for acl, rules in ACL_DEFINITIONS.items() for r in rules if r[1] == "deny"
]

def rand_acl_permit():
    """Return a random permit rule entry."""
    return random.choice(_PERMIT_RULES)

def rand_acl_deny():
    """Return a random deny rule entry."""
    return random.choice(_DENY_RULES)

def _ip_for_iface(iface):
    """Return a plausible IP for the given interface name."""
    if iface == "outside":   return rand_outside()
    if iface == "inside":    return rand_inside()
    if iface in ("dmz", "voice-dmz"): return rand_dmz()
    return rand_outside()  # any / unknown

# ─────────────────────────────────────────────
#  ASA syslog message templates
# ─────────────────────────────────────────────
# (severity, template_fn, weight)
# ASA format: %ASA-severity-msgid: message text

def _permit_log_106015():
    acl, r = rand_acl_permit()
    src_ip, dst_ip = _ip_for_iface(r[3]), _ip_for_iface(r[4])
    dst_port = r[5] if r[5] else rand_port()
    return (f"%ASA-6-106015: access-list {acl} permitted {r[2]} "
            f"{r[3]}/{src_ip}({rand_port()}) -> {r[4]}/{dst_ip}({dst_port}) "
            f"hit-cnt 1 first hit [{r[0]:#06x}]")

def _permit_log_106100():
    acl, r = rand_acl_permit()
    src_ip, dst_ip = _ip_for_iface(r[3]), _ip_for_iface(r[4])
    dst_port = r[5] if r[5] else rand_port()
    return (f"%ASA-6-106100: access-list {acl} permitted {r[2]} "
            f"{r[3]}/{src_ip}({rand_port()}) -> {r[4]}/{dst_ip}({dst_port}) "
            f"hit-cnt 1 first hit [{r[0]:#06x}] "
            f"hash codes 0x{random.randint(0,0xFFFFFFFF):08x} 0x{random.randint(0,0xFFFFFFFF):08x}")

def _deny_log_106023():
    acl, r = rand_acl_deny()
    src_ip, dst_ip = _ip_for_iface(r[3]), _ip_for_iface(r[4])
    dst_port = r[5] if r[5] else rand_port()
    return (f"%ASA-4-106023: Deny {r[2]} src {r[3]}:{src_ip}/{rand_port()} "
            f"dst {r[4]}:{dst_ip}/{dst_port} "
            f"by access-group \"{acl}\" [{r[0]}]")

def _deny_log_106100():
    acl, r = rand_acl_deny()
    src_ip, dst_ip = _ip_for_iface(r[3]), _ip_for_iface(r[4])
    dst_port = r[5] if r[5] else rand_port()
    return (f"%ASA-4-106100: access-list {acl} denied {r[2]} "
            f"{r[3]}/{src_ip}({rand_port()}) -> {r[4]}/{dst_ip}({dst_port}) "
            f"hit-cnt 1 first hit [{r[0]:#06x}] "
            f"hash codes 0x{random.randint(0,0xFFFFFFFF):08x} 0x{random.randint(0,0xFFFFFFFF):08x}")

def _deny_log_106001():
    acl, r = rand_acl_deny()
    src_ip, dst_ip = _ip_for_iface(r[3]), _ip_for_iface(r[4])
    return (f"%ASA-4-106001: Inbound TCP connection denied from "
            f"{src_ip}/{rand_port()} to {dst_ip}/{rand_port()} "
            f"flags SYN  on interface {r[3]}")

def _deny_log_106006():
    acl, r = rand_acl_deny()
    src_ip, dst_ip = _ip_for_iface(r[3]), _ip_for_iface(r[4])
    return (f"%ASA-4-106006: Deny inbound UDP from "
            f"{src_ip}/{rand_port()} to {dst_ip}/{rand_port()} "
            f"on interface {r[3]}")


ASA_TEMPLATES = [

    # ── Connection built / teardown (most common) ──────────────────
    (SEV_INFO, lambda: (
        f"%ASA-6-302013: Built inbound TCP connection {rand_xlate_id()} for "
        f"outside:{rand_outside()}/{rand_port()} ({rand_outside()}/{rand_port()}) to "
        f"inside:{rand_inside()}/{random.choice([80,443,22,3389,8080])} "
        f"({rand_inside()}/{random.choice([80,443,22,3389,8080])})"
    ), 20),
    (SEV_INFO, lambda: (
        f"%ASA-6-302014: Teardown TCP connection {rand_xlate_id()} for "
        f"outside:{rand_outside()}/{rand_port()} to inside:{rand_inside()}/{random.choice([80,443,22])} "
        f"duration 0:{random.randint(0,59):02d}:{random.randint(0,59):02d} "
        f"bytes {random.randint(500, 5000000)} {random.choice(['TCP FINs', 'TCP Reset-I', 'TCP Reset-O', 'SYN Timeout'])}"
    ), 18),
    (SEV_INFO, lambda: (
        f"%ASA-6-302015: Built inbound UDP connection {rand_xlate_id()} for "
        f"outside:{rand_outside()}/{rand_port()} to inside:{rand_inside()}/{random.choice([53,123,161,514])}"
    ), 10),
    (SEV_INFO, lambda: (
        f"%ASA-6-302016: Teardown UDP connection {rand_xlate_id()} for "
        f"outside:{rand_outside()}/{rand_port()} to inside:{rand_inside()}/{random.choice([53,123,161])} "
        f"duration 0:00:{random.randint(0,59):02d} bytes {random.randint(50, 50000)}"
    ), 8),
    (SEV_INFO, lambda: (
        f"%ASA-6-302020: Built ICMP connection for "
        f"faddr {rand_outside()}/0 gaddr {rand_inside()}/0 laddr {rand_inside()}/0"
    ), 5),
    (SEV_INFO, lambda: (
        f"%ASA-6-302021: Teardown ICMP connection for "
        f"faddr {rand_outside()}/0 gaddr {rand_inside()}/0 laddr {rand_inside()}/0"
    ), 5),

    # ── ACL Permit logs ──────────────────────────────────────────────
    # 106015: "access-list <name> permitted <proto> <src> -> <dst>"
    # Emitted when logging is enabled on a permit ACE.
    (SEV_INFO,    _permit_log_106015, 18),
    # 106100 permitted: unified permit hit-count log (seen with 'log' keyword on ACE)
    (SEV_INFO,    _permit_log_106100, 15),

    # ── ACL Deny logs ────────────────────────────────────────────────
    # 106023: explicit deny by a named ACE
    (SEV_WARNING, _deny_log_106023, 14),
    # 106100 denied: unified hit-count deny
    (SEV_WARNING, _deny_log_106100, 10),
    # 106001: implicit deny — inbound TCP traffic (catchall at end of ACL)
    (SEV_WARNING, _deny_log_106001, 6),
    # 106006: implicit deny — inbound UDP traffic
    (SEV_WARNING, _deny_log_106006, 5),
    # 106021: uRPF / spoofed source address (RFC1918 block rules)
    (SEV_WARNING, lambda: (
        f"%ASA-4-106021: Deny UDP reverse path check from {rand_bad_ip()} to "
        f"{rand_inside()} on interface outside"
    ), 4),
    (SEV_WARNING, lambda: (
        f"%ASA-4-106021: Deny TCP reverse path check from "
        f"{random.choice([10, 172, 192])}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)} "
        f"to {rand_inside()} on interface outside"
    ), 3),
    # 106014: ICMP explicitly denied
    (SEV_WARNING, lambda: (
        f"%ASA-4-106014: Deny inbound icmp src outside:{rand_bad_ip()} dst inside:{rand_inside()} "
        f"(type {random.randint(0,15)}, code {random.randint(0,3)})"
    ), 4),

    # ── NAT / PAT ───────────────────────────────────────────────────
    (SEV_INFO, lambda: (
        f"%ASA-6-305011: Built dynamic TCP translation from inside:{rand_inside()}/{rand_port()} "
        f"to outside:{rand_outside()}/{rand_port()}"
    ), 10),
    (SEV_INFO, lambda: (
        f"%ASA-6-305012: Teardown dynamic TCP translation from inside:{rand_inside()}/{rand_port()} "
        f"to outside:{rand_outside()}/{rand_port()} duration 0:{random.randint(0,59):02d}:{random.randint(0,59):02d}"
    ), 8),

    # ── VPN / Authentication ─────────────────────────────────────────
    (SEV_NOTICE, lambda: (
        f"%ASA-5-722033: Group <{random.choice(VPNGROUPS)}> User <{rand_user()}> IP <{rand_outside()}> "
        f"First TCP SYN {random.choice(['to', 'from'])} {rand_outside()}/{rand_port()}"
    ), 5),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-722037: Group <{random.choice(VPNGROUPS)}> User <{rand_user()}> IP <{rand_outside()}> "
        f"SVC closing connection: {random.choice(['Transport Close', 'User Requested', 'Reconnecting'])}"
    ), 4),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-713228: Group = {random.choice(VPNGROUPS)}, IP = {rand_outside()}, "
        f"IKE SA Proposal # 1, Transform # 1 acceptable"
    ), 3),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-713049: Group = {random.choice(VPNGROUPS)}, IP = {rand_outside()}, "
        f"Security negotiation complete for {random.choice(['LAN-to-LAN Group', 'User'])} "
        f"Responder, Inbound SPI = 0x{random.randint(0,0xFFFFFFFF):08x}, "
        f"Outbound SPI = 0x{random.randint(0,0xFFFFFFFF):08x}"
    ), 3),
    (SEV_WARNING, lambda: (
        f"%ASA-4-113019: Group = {random.choice(VPNGROUPS)}, Username = {rand_user()}, "
        f"IP = {rand_outside()}, Session disconnected. Session Type: SSL, Duration: "
        f"{random.randint(0,8)}h:{random.randint(0,59)}m:{random.randint(0,59)}s, "
        f"Bytes xmt: {random.randint(1000,10000000)}, Bytes rcv: {random.randint(1000,10000000)}, "
        f"Reason: {random.choice(['User Requested', 'Idle Timeout', 'Max Time Exceeded'])}"
    ), 4),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-111008: User '{rand_user()}' executed the 'enable' command."
    ), 3),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-502103: User priv level changed: Uname: {rand_user()} From: 1 To: 15"
    ), 2),
    (SEV_WARNING, lambda: (
        f"%ASA-4-113021: Attempted console login failed. Username {rand_user()} from {rand_outside()}"
    ), 2),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-111010: User '{rand_user()}', running 'CLI' from IP {rand_inside()}, "
        f"executed 'show conn count'"
    ), 3),

    # ── Threat detection / IPS ───────────────────────────────────────
    (SEV_WARNING, lambda: (
        f"%ASA-4-733100: [ Scanning] drop rate-1 exceeded. Current burst rate is "
        f"{random.randint(10,500)} per second, max configured rate is "
        f"{random.randint(500,2000)}; Current average rate is "
        f"{random.randint(1,100)} per second, max configured rate is "
        f"{random.randint(100,500)}; Cumulative total count is {random.randint(100,100000)}"
    ), 4),
    (SEV_WARNING, lambda: (
        f"%ASA-4-733101: [ {random.choice(['Scanning','SYN Attack','DoS Attack'])}] "
        f"host {rand_bad_ip()} rate-1 exceeded. Current burst rate is "
        f"{random.randint(50,1000)} per second"
    ), 4),
    (SEV_CRITICAL, lambda: (
        f"%ASA-2-106017: Deny IP due to Land Attack from {rand_bad_ip()} to {rand_inside()}"
    ), 1),
    (SEV_WARNING, lambda: (
        f"%ASA-4-419002: Received duplicate TCP SYN from {random.choice(['inside','outside'])}:"
        f"{rand_bad_ip()}/{rand_port()} to {random.choice(['inside','outside'])}:{rand_inside()}/{rand_port()}"
    ), 3),
    (SEV_WARNING, lambda: (
        f"%ASA-4-507003: {random.choice(['tcp','udp'])} flow from {random.choice(['inside','outside'])}:"
        f"{rand_bad_ip()}/{rand_port()} to {random.choice(['outside','inside'])}:{rand_inside()}/{rand_port()} "
        f"terminated by inspection engine, reason - {random.choice(['Packet flood detected','Max embryonic connections reached','SYN flood'])}"
    ), 3),

    # ── Failover ─────────────────────────────────────────────────────
    (SEV_NOTICE, lambda: (
        f"%ASA-5-105001: (Primary) Disabling failover"
    ), 1),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-105003: (Primary) Monitoring on interface {random.choice(['inside','outside','dmz'])} waiting"
    ), 2),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-105004: (Primary) Monitoring on interface {random.choice(['inside','outside','dmz'])} normal"
    ), 2),
    (SEV_CRITICAL, lambda: (
        f"%ASA-2-105009: (Primary) Testing on interface {random.choice(['inside','outside'])} Failed"
    ), 1),

    # ── System / hardware ────────────────────────────────────────────
    (SEV_NOTICE, lambda: (
        f"%ASA-5-111001: Begin configuration: {rand_user()} writing to terminal"
    ), 2),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-199001: Reload command is issued from the console by {rand_user()}"
    ), 1),
    (SEV_WARNING, lambda: (
        f"%ASA-4-411004: Interface {random.choice(['outside','inside','dmz'])}: "
        f"this interface has entered a {random.choice(['half-duplex','error-disabled'])} state"
    ), 2),
    (SEV_INFO, lambda: (
        f"%ASA-6-315011: SSH session from {rand_inside()} on interface mgmt for user \"{rand_user()}\" {random.choice(['started','Disconnected'])}"
    ), 4),
    (SEV_INFO, lambda: (
        f"%ASA-6-605005: Login permitted from {rand_inside()}/{rand_port()} to "
        f"mgmt:{DEVICE_IP}/{random.choice([22,443,8443])} for user \"{rand_user()}\""
    ), 4),
    (SEV_WARNING, lambda: (
        f"%ASA-4-605004: Login denied from {rand_bad_ip()}/{rand_port()} to "
        f"outside:{rand_outside()}/{random.choice([22,23,80,443,3389])} for user \"{rand_user()}\""
    ), 3),
    (SEV_INFO, lambda: (
        f"%ASA-6-713172: Automatic NAT Detection Status:  Remote end  {random.choice(['is','is not'])} behind a NAT device"
    ), 3),

    # ── Connection limits / resource exhaustion ──────────────────────
    (SEV_WARNING, lambda: (
        f"%ASA-4-201011: Connection limit exceeded {random.randint(2000,10000)}/{random.randint(50000,250000)} "
        f"for inbound TCP connection from {rand_bad_ip()}/{rand_port()} to {rand_inside()}/{rand_port()}"
    ), 2),
    (SEV_WARNING, lambda: (
        f"%ASA-4-201012: Connection limit exceeded {random.randint(2000,10000)}/{random.randint(50000,250000)} "
        f"for inbound UDP connection from {rand_bad_ip()}/{rand_port()} to {rand_inside()}/{rand_port()}"
    ), 2),
    (SEV_NOTICE, lambda: (
        f"%ASA-5-304001: {rand_inside()} Accessed URL {rand_dmz()}://{rand_outside()}/path"
    ), 3),
]

_weights = [t[2] for t in ASA_TEMPLATES]

# ─────────────────────────────────────────────
#  Formatters
# ─────────────────────────────────────────────

def format_rfc3164(severity, message):
    priority  = pri(FAC_LOCAL4, severity)
    timestamp = datetime.now().strftime("%b %d %H:%M:%S").replace(" 0", "  ")
    return f"<{priority}>{timestamp} {DEVICE_NAME} : {message}"

def format_rfc5424(severity, message):
    priority  = pri(FAC_LOCAL4, severity)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return f"<{priority}>1 {timestamp} {DEVICE_NAME} ASA - - - {message}"

def send_msg(sock, severity, message):
    payload = format_rfc3164(severity, message) if SYSLOG_VERSION == 3164 else format_rfc5424(severity, message)
    try:
        sock.sendto(payload.encode(), (COLLECTOR_HOST, COLLECTOR_PORT))
        log.info(f"[MSG] {payload}")
        return True
    except Exception as e:
        log.warning(f"Send error: {e}")
        return False

# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    log.info("=" * 65)
    log.info("ASA Syslog Simulator starting")
    log.info(f"  Device      : {DEVICE_NAME} ({DEVICE_IP})")
    log.info(f"  ASA Version : {ASA_VERSION}  |  Failover: {FAILOVER_ROLE}")
    log.info(f"  Format      : RFC {SYSLOG_VERSION}")
    log.info(f"  Collector   : {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    log.info(f"  Interval    : {MIN_INTERVAL}–{MAX_INTERVAL}s  |  Bursts: {BURST_ENABLED}")
    log.info("=" * 65)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    # Startup sequence
    startup_msgs = [
        (SEV_NOTICE,  f"%ASA-5-111009: User '{DEVICE_NAME}' executed cmd: no failover"),
        (SEV_NOTICE,  f"%ASA-5-199001: Cisco Adaptive Security Appliance Version {ASA_VERSION} "
                      f"(Build Date: Fri Jan  5 12:00:00 UTC 2024)"),
        (SEV_INFO,    f"%ASA-6-199002: PIX/ASA boot process complete"),
        (SEV_NOTICE,  f"%ASA-5-105001: ({FAILOVER_ROLE.capitalize()}) Disabling failover"),
        (SEV_NOTICE,  f"%ASA-5-105003: ({FAILOVER_ROLE.capitalize()}) Monitoring on interface outside waiting"),
        (SEV_NOTICE,  f"%ASA-5-105004: ({FAILOVER_ROLE.capitalize()}) Monitoring on interface outside normal"),
        (SEV_NOTICE,  f"%ASA-5-713049: SNMP agent on host {DEVICE_NAME} is undergoing a cold start"),
    ]
    for sev, msg in startup_msgs:
        send_msg(sock, sev, msg)
        time.sleep(0.3)

    msg_count  = 0
    burst_prob = 0.04   # 4% chance of an attack burst per cycle

    while True:
        interval = random.uniform(MIN_INTERVAL, MAX_INTERVAL)

        # ── Attack / event burst ───────────────────────────────────
        if BURST_ENABLED and random.random() < burst_prob:
            attacker  = rand_bad_ip()
            target    = rand_inside()
            attack_type = random.choice(["port-scan", "brute-force-ssh", "syn-flood", "reconnect-storm"])

            log.info(f"[BURST] Simulating {attack_type} from {attacker}")
            burst_msgs = []
            if attack_type == "port-scan":
                for port in random.sample(range(1, 1024), 15):
                    burst_msgs.append((SEV_WARNING,
                        f"%ASA-4-106023: Deny tcp src outside:{attacker}/{rand_port()} "
                        f"dst inside:{target}/{port} by access-group \"OUTSIDE-IN\" [150]"))
                burst_msgs.append((SEV_WARNING,
                    f"%ASA-4-733101: [ Scanning] host {attacker} rate-1 exceeded. "
                    f"Current burst rate is {random.randint(50,500)} per second"))
                burst_msgs.append((SEV_WARNING,
                    f"%ASA-4-106021: Deny TCP reverse path check from {attacker} "
                    f"to {target} on interface outside"))

            elif attack_type == "brute-force-ssh":
                for _ in range(8):
                    burst_msgs.append((SEV_WARNING,
                        f"%ASA-4-605004: Login denied from {attacker}/{rand_port()} "
                        f"to outside:{rand_outside()}/22 for user \"{random.choice(['root','admin','oracle','cisco'])}\""))
                    burst_msgs.append((SEV_WARNING,
                        f"%ASA-4-106023: Deny tcp src outside:{attacker}/{rand_port()} "
                        f"dst inside:{target}/22 by access-group \"OUTSIDE-IN\" [100]"))
                burst_msgs.append((SEV_CRITICAL,
                    f"%ASA-2-113022: AAA Marking TACACS+ server {rand_inside()} in group tacacs+ as FAILED"))

            elif attack_type == "syn-flood":
                for _ in range(10):
                    burst_msgs.append((SEV_WARNING,
                        f"%ASA-4-419002: Received duplicate TCP SYN from outside:{attacker}/{rand_port()} "
                        f"to inside:{target}/{random.choice([80,443,8080])}"))
                    burst_msgs.append((SEV_WARNING,
                        f"%ASA-4-106001: Inbound TCP connection denied from "
                        f"{attacker}/{rand_port()} to {target}/{random.choice([80,443,8080])} "
                        f"flags SYN  on interface outside"))
                burst_msgs.append((SEV_WARNING,
                    f"%ASA-4-733100: [ Scanning] drop rate-1 exceeded. "
                    f"Current burst rate is {random.randint(200,1000)} per second, max configured rate is 1000"))

            elif attack_type == "reconnect-storm":
                for _ in range(6):
                    xid = rand_xlate_id()
                    burst_msgs += [
                        (SEV_INFO,    f"%ASA-6-302013: Built inbound TCP connection {xid} for "
                                      f"outside:{attacker}/{rand_port()} to inside:{target}/443"),
                        (SEV_INFO,    f"%ASA-6-302014: Teardown TCP connection {xid} for "
                                      f"outside:{attacker}/{rand_port()} to inside:{target}/443 "
                                      f"duration 0:00:00 bytes 0 SYN Timeout"),
                    ]

            for sev, msg in burst_msgs:
                send_msg(sock, sev, msg)
                time.sleep(random.uniform(0.05, 0.3))
                msg_count += 1
        else:
            # Normal weighted-random message
            tmpl = random.choices(ASA_TEMPLATES, weights=_weights)[0]
            sev, template_fn, _ = tmpl
            msg = template_fn()
            if send_msg(sock, sev, msg):
                msg_count += 1

        time.sleep(interval)


if __name__ == "__main__":
    main()
