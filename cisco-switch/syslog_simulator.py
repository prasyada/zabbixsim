#!/usr/bin/env python3
"""
Cisco Switch Syslog Simulator
Emits realistic Cisco IOS/IOS-XE syslog messages over UDP (RFC 5424 / RFC 3164).

Environment variables:
  DEVICE_NAME       Hostname of the switch            (default: CORE-SW-01)
  DEVICE_IP         Management IP of the switch       (default: 192.168.1.10)
  IOS_VERSION       IOS version string                (default: 16.12.5)
  SYSLOG_VERSION    3164 or 5424                      (default: 3164)
  COLLECTOR_HOST    Syslog server IP                  (default: 127.0.0.1)
  COLLECTOR_PORT    Syslog server UDP port            (default: 514)
  MIN_INTERVAL      Min seconds between messages      (default: 5)
  MAX_INTERVAL      Max seconds between messages      (default: 30)
  BURST_ENABLED     true/false — occasional log bursts (default: true)
  LOG_LEVEL         debug / info / warning            (default: info)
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
DEVICE_NAME     = os.getenv("DEVICE_NAME",     "CORE-SW-01")
DEVICE_IP       = os.getenv("DEVICE_IP",       "192.168.1.10")
IOS_VERSION     = os.getenv("IOS_VERSION",     "16.12.5")
SYSLOG_VERSION  = int(os.getenv("SYSLOG_VERSION", "3164"))
COLLECTOR_HOST  = os.getenv("COLLECTOR_HOST",  "127.0.0.1")
COLLECTOR_PORT  = int(os.getenv("COLLECTOR_PORT",  "514"))
MIN_INTERVAL    = float(os.getenv("MIN_INTERVAL",   "5"))
MAX_INTERVAL    = float(os.getenv("MAX_INTERVAL",   "30"))
BURST_ENABLED   = os.getenv("BURST_ENABLED", "true").lower() == "true"
LOG_LEVEL       = os.getenv("LOG_LEVEL", "info").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("syslog-sim")

# ─────────────────────────────────────────────
#  Syslog Facility & Severity codes
# ─────────────────────────────────────────────
# Cisco uses facility=local7 (23) by default
FAC_LOCAL7 = 23

SEV_EMERGENCY = 0   # System unusable
SEV_ALERT     = 1   # Immediate action needed
SEV_CRITICAL  = 2   # Critical condition
SEV_ERROR     = 3   # Error condition
SEV_WARNING   = 4   # Warning
SEV_NOTICE    = 5   # Normal but significant
SEV_INFO      = 6   # Informational
SEV_DEBUG     = 7   # Debug

def pri(facility, severity):
    return facility * 8 + severity

# ─────────────────────────────────────────────
#  Cisco IOS syslog message templates
# ─────────────────────────────────────────────
# Format: (severity, facility_mnemonic, message_template, weight)
# %FACILITY-SEVERITY-MNEMONIC: message

INTERFACES = [f"GigabitEthernet1/0/{i}" for i in range(1, 49)] + \
             [f"TenGigabitEthernet1/0/{i}" for i in range(1, 5)]
SHORT_IFACES = [f"Gi1/0/{i}" for i in range(1, 49)] + \
               [f"Te1/0/{i}" for i in range(1, 5)]

VLANS       = [1, 10, 20, 30, 40, 50, 100, 110, 200, 999]
MAC_ADDRS   = [":".join(f"{random.randint(0,255):02x}" for _ in range(6)) for _ in range(50)]
PEER_IPS    = [f"192.168.{random.randint(1,5)}.{random.randint(1,254)}" for _ in range(20)]
PROCESS_IDS = list(range(1, 200))

def rand_iface():
    return random.choice(INTERFACES)

def rand_short_iface():
    return random.choice(SHORT_IFACES)

def rand_mac():
    return random.choice(MAC_ADDRS)

def rand_vlan():
    return random.choice(VLANS)

def rand_peer():
    return random.choice(PEER_IPS)


# Each entry: (severity, mnemonic_prefix, template_fn, weight)
# template_fn() returns the Cisco-style message text

SYSLOG_TEMPLATES = [

    # ── LINK status (most common) ──────────────────────────
    (SEV_NOTICE, "LINEPROTO",
     lambda: f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {rand_iface()}, changed state to up",
     15),
    (SEV_NOTICE, "LINEPROTO",
     lambda: f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {rand_iface()}, changed state to down",
     10),
    (SEV_NOTICE, "LINK",
     lambda: f"%LINK-3-UPDOWN: Interface {rand_iface()}, changed state to up",
     12),
    (SEV_NOTICE, "LINK",
     lambda: f"%LINK-3-UPDOWN: Interface {rand_iface()}, changed state to down",
     8),
    (SEV_WARNING, "LINK",
     lambda: f"%LINK-4-CHANGED: Interface {rand_iface()}, changed state to administratively down",
     4),

    # ── STP ────────────────────────────────────────────────
    (SEV_NOTICE, "SPANTREE",
     lambda: f"%SPANTREE-5-TOPOTRAP: Topology change detected on {rand_iface()}",
     5),
    (SEV_NOTICE, "SPANTREE",
     lambda: f"%SPANTREE-5-EXTENDED_SYSID: Extended SysID enabled for type vlan",
     2),
    (SEV_NOTICE, "SPANTREE",
     lambda: f"%SPANTREE-5-PORTDBL: Port {rand_short_iface()} in vlan {rand_vlan()} is now the designated port",
     3),
    (SEV_WARNING, "SPANTREE",
     lambda: f"%SPANTREE-4-ROOTGUARD_BLOCK: Root guard blocking port {rand_iface()} on VLAN{rand_vlan():04d}.",
     2),
    (SEV_NOTICE, "SPANTREE",
     lambda: f"%SPANTREE-5-PORTFWD: {rand_iface()} vlan {rand_vlan()} moved to Forwarding",
     4),

    # ── CDP ─────────────────────────────────────────────────
    (SEV_INFO, "CDP",
     lambda: f"%CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on {rand_iface()} (not half duplex), with neighbor",
     3),
    (SEV_NOTICE, "CDP",
     lambda: f"%CDP-5-NEIGHBOR_ADDED: Neighbor {DEVICE_NAME}-{random.randint(1,5)}.company.com added on port {rand_iface()}",
     3),
    (SEV_NOTICE, "CDP",
     lambda: f"%CDP-5-NEIGHBOR_DELETE: Neighbor deleted from port {rand_iface()}",
     2),

    # ── MAC / Port Security ────────────────────────────────
    (SEV_NOTICE, "MAC",
     lambda: f"%MAC_MOVE-SP-4-NOTIF: Host {rand_mac()} in vlan {rand_vlan()} is flapping between port {rand_short_iface()} and port {rand_short_iface()}",
     3),
    (SEV_WARNING, "PORT_SECURITY",
     lambda: f"%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address {rand_mac()} on port {rand_iface()}.",
     2),
    (SEV_NOTICE, "PORTSEC",
     lambda: f"%PORTSEC-2-PSECURE_VIOLATION: Security violation on {rand_iface()}, Vlan {rand_vlan()}: MAC addr {rand_mac()}",
     2),

    # ── Authentication ─────────────────────────────────────
    (SEV_NOTICE, "SEC_LOGIN",
     lambda: f"%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: {rand_peer()}] [localport: 22] at {datetime.now().strftime('%H:%M:%S')} UTC",
     6),
    (SEV_WARNING, "SEC_LOGIN",
     lambda: f"%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: {rand_peer()}] [localport: 22] at {datetime.now().strftime('%H:%M:%S')} UTC",
     3),
    (SEV_NOTICE, "SEC_LOGIN",
     lambda: f"%SEC_LOGIN-5-QUIET_MODE_ON: Still timeleft for watching failures is {random.randint(1,60)} secs, [user: admin] [Source: {rand_peer()}]",
     1),
    (SEV_INFO, "SYS",
     lambda: f"%SYS-5-CONFIG_I: Configured from console by admin on vty{random.randint(0,4)} ({rand_peer()})",
     4),
    (SEV_INFO, "SYS",
     lambda: f"%SYS-6-LOGOUT: User admin has exited tty session {random.randint(1,5)}({rand_peer()})",
     3),

    # ── OSPF ───────────────────────────────────────────────
    (SEV_NOTICE, "OSPF",
     lambda: f"%OSPF-5-ADJCHG: Process {random.randint(1,10)}, Nbr {rand_peer()} on {rand_iface()} from LOADING to FULL, Loading Done",
     4),
    (SEV_WARNING, "OSPF",
     lambda: f"%OSPF-4-ADJCHG: Process {random.randint(1,10)}, Nbr {rand_peer()} on {rand_iface()} from FULL to DOWN, Neighbor Down: Dead timer expired",
     3),
    (SEV_NOTICE, "OSPF",
     lambda: f"%OSPF-5-ADJCHG: Process {random.randint(1,10)}, Nbr {rand_peer()} on {rand_iface()} from INIT to EXSTART",
     2),

    # ── HSRP ───────────────────────────────────────────────
    (SEV_NOTICE, "HSRP",
     lambda: f"%HSRP-5-STATECHANGE: Vlan{rand_vlan()} Grp {random.randint(0,10)} state Active -> Standby",
     2),
    (SEV_NOTICE, "HSRP",
     lambda: f"%HSRP-5-STATECHANGE: Vlan{rand_vlan()} Grp {random.randint(0,10)} state Standby -> Active",
     2),

    # ── System / Hardware ──────────────────────────────────
    (SEV_NOTICE, "SYS",
     lambda: f"%SYS-5-RELOAD: Reload requested by admin on vty{random.randint(0,4)} ({rand_peer()}). Reload Reason: Reload command.",
     1),
    (SEV_NOTICE, "ENVM",
     lambda: f"%ENVM-5-BOARD_TEMP_HIGH: Board temperature has reached warning threshold: {random.randint(60,75)}C",
     2),
    (SEV_CRITICAL, "ENVM",
     lambda: f"%ENVM-3-BOARD_TEMP_CRITICAL: Board temperature has reached critical threshold: {random.randint(75,90)}C",
     1),
    (SEV_NOTICE, "FAN",
     lambda: f"%PLATFORM_FAN-3-FAN_FAILED: Fan module {random.randint(1,3)} failed",
     1),
    (SEV_NOTICE, "ENVIRONMENTAL",
     lambda: f"%ENVIRONMENTAL-3-SENSOR: Environmental sensor: temp={random.randint(40,75)}C",
     2),

    # ── ACL / Security ─────────────────────────────────────
    (SEV_INFO, "SEC",
     lambda: f"%SEC-6-IPACCESSLOGP: list ACL-INTERNET-IN permitted tcp {rand_peer()}({random.randint(1024,65535)}) -> {rand_peer()}(443), {random.randint(1,100)} packets",
     5),
    (SEV_WARNING, "SEC",
     lambda: f"%SEC-6-IPACCESSLOGP: list ACL-INTERNET-IN denied tcp {rand_peer()}({random.randint(1024,65535)}) -> {rand_peer()}(22), {random.randint(1,50)} packets",
     4),
    (SEV_WARNING, "SEC",
     lambda: f"%SEC-6-IPACCESSLOGDP: list ACL-BLOCK-SCAN denied icmp {rand_peer()} -> {rand_peer()}, {random.randint(1,500)} packets",
     3),

    # ── VTP / VLAN ─────────────────────────────────────────
    (SEV_NOTICE, "VTP",
     lambda: f"%VTP-5-TOPOTRAP: Topology change generated from VTP",
     2),
    (SEV_WARNING, "VTP",
     lambda: f"%VTP-4-VLAN_DATABASE_FULL: VTP VLAN database full, not modifying",
     1),
    (SEV_NOTICE, "DTP",
     lambda: f"%DTP-5-TRUNKPORTON: Port {rand_iface()} has become dot1q trunk",
     3),

    # ── Memory / CPU ───────────────────────────────────────
    (SEV_WARNING, "SYS",
     lambda: f"%SYS-4-CPUHOG: Task ran for {random.randint(2000,8000)} msecs, more than {random.randint(500,2000)} msecs ({random.randint(1,99)}/{random.randint(1,99)}), Process = {random.choice(['IP Input','Spanning Tree','SNMP ENGINE','BGP Router'])}",
     2),
    (SEV_CRITICAL, "SYS",
     lambda: f"%SYS-2-MALLOCFAIL: Memory allocation of {random.randint(1024,65536)} bytes failed from 0x{random.randint(0,0xFFFFFFFF):08X}, Pool: Processor",
     1),
    (SEV_WARNING, "PLATFORM_MEM",
     lambda: f"%PLATFORM_MEM-4-MEM_THRESHOLD: Memory usage is {random.randint(75,90)}%, over configured threshold {random.randint(70,85)}%",
     2),

    # ── NTP ────────────────────────────────────────────────
    (SEV_NOTICE, "NTP",
     lambda: f"%NTP-5-PEERSYNC: NTP synced to peer {rand_peer()}",
     2),
    (SEV_WARNING, "NTP",
     lambda: f"%NTP-4-PEERNOTSYNCED: NTP peer {rand_peer()} is not synchronized",
     2),

    # ── Informational routine ──────────────────────────────
    (SEV_INFO, "SYS",
     lambda: f"%SYS-5-PRIV_AUTH_PASS: Privilege level set to 15 by admin on vty{random.randint(0,4)} ({rand_peer()})",
     3),
    (SEV_INFO, "SNMP",
     lambda: f"%SNMP-5-COLDSTART: SNMP agent on host {DEVICE_NAME} is undergoing a cold start",
     1),
    (SEV_INFO, "SNMP",
     lambda: f"%SNMP-5-WARMSTART: SNMP agent on host {DEVICE_NAME} is undergoing a warm start",
     1),
]

# Separate weights list
_weights = [t[3] for t in SYSLOG_TEMPLATES]

# ─────────────────────────────────────────────
#  RFC 3164 formatter (traditional BSD syslog)
# ─────────────────────────────────────────────

def format_rfc3164(severity, message):
    facility = FAC_LOCAL7
    priority  = pri(facility, severity)
    timestamp = datetime.now().strftime("%b %d %H:%M:%S").replace(" 0", "  ")
    return f"<{priority}>{timestamp} {DEVICE_NAME} {message}"

# ─────────────────────────────────────────────
#  RFC 5424 formatter (structured syslog)
# ─────────────────────────────────────────────

def format_rfc5424(severity, message):
    facility = FAC_LOCAL7
    priority  = pri(facility, severity)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    version   = 1
    hostname  = DEVICE_NAME
    app_name  = "IOS-XE"
    proc_id   = str(random.choice(PROCESS_IDS))
    msg_id    = "-"
    sd        = "-"
    return f"<{priority}>{version} {timestamp} {hostname} {app_name} {proc_id} {msg_id} {sd} {message}"

# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    log.info("=" * 60)
    log.info("Syslog Simulator starting")
    log.info(f"  Device   : {DEVICE_NAME} ({DEVICE_IP})")
    log.info(f"  IOS      : {IOS_VERSION}")
    log.info(f"  Format   : RFC {SYSLOG_VERSION}")
    log.info(f"  Collector: {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    log.info(f"  Interval : {MIN_INTERVAL}–{MAX_INTERVAL}s  |  Bursts: {BURST_ENABLED}")
    log.info("=" * 60)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    # Send startup messages
    startup_msgs = [
        (SEV_NOTICE, f"%SYS-5-RESTART: System restarted -- Cisco IOS Software, Version {IOS_VERSION}"),
        (SEV_INFO,   f"%SYS-6-BOOTTIME: Time taken to reboot after reload = {random.randint(60, 300)} seconds"),
        (SEV_NOTICE, f"%LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan1, changed state to up"),
        (SEV_NOTICE, f"%SNMP-5-COLDSTART: SNMP agent on host {DEVICE_NAME} is undergoing a cold start"),
        (SEV_NOTICE, f"%NTP-5-PEERSYNC: NTP synced to peer {rand_peer()}"),
    ]

    for sev, msg in startup_msgs:
        payload = format_rfc3164(sev, msg) if SYSLOG_VERSION == 3164 else format_rfc5424(sev, msg)
        try:
            sock.sendto(payload.encode(), (COLLECTOR_HOST, COLLECTOR_PORT))
            log.info(f"[STARTUP] {payload}")
        except Exception as e:
            log.warning(f"Send error: {e}")
        time.sleep(0.5)

    msg_count  = 0
    burst_prob = 0.05   # 5% chance of a burst event per interval

    while True:
        # Random normal interval
        interval = random.uniform(MIN_INTERVAL, MAX_INTERVAL)

        # Occasional burst (link flap, STP reconvergence, etc.)
        if BURST_ENABLED and random.random() < burst_prob:
            iface = rand_iface()
            vlan  = rand_vlan()
            burst = [
                (SEV_NOTICE, f"%LINK-3-UPDOWN: Interface {iface}, changed state to down"),
                (SEV_NOTICE, f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {iface}, changed state to down"),
                (SEV_NOTICE, f"%SPANTREE-5-TOPOTRAP: Topology change detected on {iface}"),
                (SEV_NOTICE, f"%SPANTREE-5-PORTDBL: Port {rand_short_iface()} in vlan {vlan} is now the designated port"),
                (SEV_NOTICE, f"%LINK-3-UPDOWN: Interface {iface}, changed state to up"),
                (SEV_NOTICE, f"%LINEPROTO-5-UPDOWN: Line protocol on Interface {iface}, changed state to up"),
                (SEV_NOTICE, f"%SPANTREE-5-PORTFWD: {iface} vlan {vlan} moved to Forwarding"),
            ]
            log.info(f"[BURST] Simulating link-flap event on {iface}")
            for sev, msg in burst:
                payload = format_rfc3164(sev, msg) if SYSLOG_VERSION == 3164 else format_rfc5424(sev, msg)
                try:
                    sock.sendto(payload.encode(), (COLLECTOR_HOST, COLLECTOR_PORT))
                    log.info(f"[MSG] {payload}")
                    msg_count += 1
                except Exception as e:
                    log.warning(f"Send error: {e}")
                time.sleep(random.uniform(0.1, 0.5))
        else:
            # Pick a weighted-random message template
            tmpl = random.choices(SYSLOG_TEMPLATES, weights=_weights)[0]
            sev, _, template_fn, _ = tmpl
            msg = template_fn()
            payload = format_rfc3164(sev, msg) if SYSLOG_VERSION == 3164 else format_rfc5424(sev, msg)

            try:
                sock.sendto(payload.encode(), (COLLECTOR_HOST, COLLECTOR_PORT))
                log.info(f"[MSG #{msg_count+1}] {payload}")
                msg_count += 1
            except Exception as e:
                log.warning(f"Send error: {e}")

        time.sleep(interval)


if __name__ == "__main__":
    main()
