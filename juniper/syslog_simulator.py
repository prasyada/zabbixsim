#!/usr/bin/env python3
"""
Juniper JUNOS Syslog Simulator (RFC 3164 / UDP)

Emits realistic JUNOS syslog messages matching the format produced by EX4300
switches running Junos 21.4R3.

JUNOS message categories:
  UI   — user interface (commit, login, config changes)
  RPD  — routing protocol daemon (OSPF, BGP, route changes)
  IFINFO / SNMP / LACPD / L2ALM / ETHD — interface and L2
  CHASSISD — chassis daemon (fan, PSU, temperature, FPC events)
  CSCRIPT — commit scripts
  SYSTEM — generic OS messages

Log format:
  <PRI>MMDD HH:MM:SS HOSTNAME DAEMON[PID]: message

Where PRI = (facility * 8) + severity
  Junos uses:
    facility=23 (local7)  for most system/routing daemons
    facility=16 (local0)  for auth events
    facility=3  (daemon)  for kernel/hardware daemons

Environment variables:
  DEVICE_NAME     JNX-SW-01
  DEVICE_IP       172.28.0.31
  SYSLOG_HOST     172.28.0.41
  SYSLOG_PORT     514
  LOG_INTERVAL    5     (seconds between messages)
"""

import os
import random
import socket
import struct
import time

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────
DEVICE_NAME   = os.environ.get("DEVICE_NAME",   "JNX-SW-01")
DEVICE_IP     = os.environ.get("DEVICE_IP",     "172.28.0.31")
SYSLOG_HOST   = os.environ.get("SYSLOG_HOST",   "172.28.0.41")
SYSLOG_PORT   = int(os.environ.get("SYSLOG_PORT",   "514"))
LOG_INTERVAL  = float(os.environ.get("LOG_INTERVAL", "5"))

# ─────────────────────────────────────────────
#  Syslog facility / severity
# ─────────────────────────────────────────────
FAC_KERN     = 0
FAC_DAEMON   = 3
FAC_AUTH     = 4
FAC_LOCAL0   = 16
FAC_LOCAL7   = 23

SEV_EMERG    = 0
SEV_ALERT    = 1
SEV_CRIT     = 2
SEV_ERR      = 3
SEV_WARNING  = 4
SEV_NOTICE   = 5
SEV_INFO     = 6
SEV_DEBUG    = 7

MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]

def timestamp():
    t = time.localtime()
    mon = MONTHS[t.tm_mon - 1]
    day = f"{t.tm_mday:2d}"
    return f"{mon} {day} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"

def pri(facility, severity):
    return f"<{facility * 8 + severity}>"

def msg(facility, severity, process, pid, text):
    ts  = timestamp()
    pri_str = pri(facility, severity)
    return f"{pri_str}{ts} {DEVICE_NAME} {process}[{pid}]: {text}"


# ─────────────────────────────────────────────
#  Process ID pool (fixed per session, like real JUNOS)
# ─────────────────────────────────────────────
PIDS = {
    "rpd":       random.randint(1100, 1199),
    "chassisd":  random.randint(1300, 1399),
    "mib2d":     random.randint(1400, 1499),
    "snmpd":     random.randint(1500, 1599),
    "lacpd":     random.randint(1600, 1699),
    "eswd":      random.randint(1700, 1799),
    "l2ald":     random.randint(1800, 1899),
    "dcd":       random.randint(1900, 1999),
    "kernel":    random.randint(  50,   99),
    "mgd":       random.randint(2000, 2099),
    "sshd":      random.randint(2100, 2199),
    "pfed":      random.randint(2200, 2299),
    "pppd":      random.randint(2300, 2399),
}

# ─────────────────────────────────────────────
#  Network state (shared state that evolves)
# ─────────────────────────────────────────────
class State:
    ospf_up        = True
    lacp_bundled   = True
    fpc0_temp      = 42
    re_temp        = 47
    fan_ok         = True
    psu_count      = 2
    login_users    = ["admin", "netops", "readonly"]
    ospf_neighbor  = "192.168.1.10"
    uplink_ports   = ["xe-0/0/0", "xe-0/0/1"]
    access_ports   = [f"ge-0/0/{i}" for i in range(48)]
    vlans          = [10, 20, 30, 40]
    commit_version = random.randint(100, 500)

state = State()

# ─────────────────────────────────────────────
#  Message generators
# ─────────────────────────────────────────────
def gen_ospf_up():
    return msg(FAC_LOCAL7, SEV_NOTICE, "rpd", PIDS["rpd"],
               f"RPD_OSPF_NBRDOWN: OSPF neighbor {state.ospf_neighbor} (realm ospf-v2 {DEVICE_IP} area 0.0.0.0) state changed from Full to Init due to KillNbr (event reason: neighbor down)")

def gen_ospf_full():
    return msg(FAC_LOCAL7, SEV_INFO, "rpd", PIDS["rpd"],
               f"RPD_OSPF_NBRUP: OSPF neighbor {state.ospf_neighbor} (realm ospf-v2 {DEVICE_IP} area 0.0.0.0) state changed from Loading to Full")

def gen_ospf_route_change():
    subnet = f"10.{random.randint(1,254)}.{random.randint(0,254)}.0/24"
    return msg(FAC_LOCAL7, SEV_INFO, "rpd", PIDS["rpd"],
               f"OSPF_NBRSTATE: route {subnet} learned via OSPF area 0.0.0.0 metric 10 from {state.ospf_neighbor}")

def gen_if_up():
    port = random.choice(state.uplink_ports)
    return msg(FAC_LOCAL7, SEV_INFO, "dcd", PIDS["dcd"],
               f"ETHD_LINK_UP: Physical link is Up: {port}")

def gen_if_down():
    port = random.choice(state.access_ports)
    return msg(FAC_LOCAL7, SEV_WARNING, "dcd", PIDS["dcd"],
               f"ETHD_LINK_DOWN: Physical link is Down: {port}")

def gen_if_duplex():
    port  = random.choice(state.access_ports)
    speed = random.choice(["100mbps", "1000mbps"])
    return msg(FAC_LOCAL7, SEV_INFO, "dcd", PIDS["dcd"],
               f"IFINFO_IFUP: {port} link up, speed {speed}, full duplex")

def gen_lacp_bundled():
    port = random.choice(state.uplink_ports)
    ae   = "ae0"
    return msg(FAC_LOCAL7, SEV_INFO, "lacpd", PIDS["lacpd"],
               f"LACPD_INTF_STATE_CHANGE: {port} bundled in {ae}: actor=Selected partner=Selected")

def gen_stp_topology():
    vlan = random.choice(state.vlans)
    port = random.choice(state.access_ports)
    return msg(FAC_LOCAL7, SEV_NOTICE, "eswd", PIDS["eswd"],
               f"L2ALM_STORM_CONTROL_ERROR_CLEAR: vlan {vlan} storm control error cleared on port {port}")

def gen_mac_learned():
    mac  = ":".join(f"{random.randint(0,255):02x}" for _ in range(6))
    vlan = random.choice(state.vlans)
    port = random.choice(state.access_ports)
    return msg(FAC_LOCAL7, SEV_DEBUG, "l2ald", PIDS["l2ald"],
               f"L2ALD_MAC_LEARN_EVENT: MAC address {mac} learned on port {port} vlan {vlan}")

def gen_commit():
    state.commit_version += 1
    user = random.choice(state.login_users)
    return msg(FAC_LOCAL7, SEV_NOTICE, "mgd", PIDS["mgd"],
               f"UI_COMMIT: User '{user}' requested 'commit' operation (comment: minor update); commit successful (version {state.commit_version})")

def gen_login():
    user = random.choice(state.login_users)
    src  = f"192.168.1.{random.randint(2, 30)}"
    return msg(FAC_LOCAL0, SEV_INFO, "sshd", PIDS["sshd"],
               f"Accepted keyboard-interactive/pam for {user} from {src} port {random.randint(1024,65535)} ssh2")

def gen_login_fail():
    user = random.choice(["guest", "admin", "root", "operator"])
    src  = f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"
    return msg(FAC_LOCAL0, SEV_WARNING, "sshd", PIDS["sshd"],
               f"Failed password for {user} from {src} port {random.randint(1024,65535)} ssh2")

def gen_chassis_temp():
    delta = random.randint(-2, 2)
    state.fpc0_temp = max(30, min(70, state.fpc0_temp + delta))
    return msg(FAC_LOCAL7, SEV_INFO, "chassisd", PIDS["chassisd"],
               f"CHASSISD_SNMP_TRAP10: FPC slot 0 temperature: {state.fpc0_temp}C OK (threshold 65C)")

def gen_chassis_fan():
    rpm = random.randint(4500, 5500)
    return msg(FAC_LOCAL7, SEV_INFO, "chassisd", PIDS["chassisd"],
               f"CHASSISD_FAN_SPEED: Fan 0 speed: {rpm} RPM (normal)")

def gen_chassis_psu():
    psu = random.randint(0, state.psu_count - 1)
    return msg(FAC_LOCAL7, SEV_NOTICE, "chassisd", PIDS["chassisd"],
               f"CHASSISD_PSM_NORMAL: Power supply {psu} OK, input 230V AC 50Hz")

def gen_snmp_trap():
    return msg(FAC_LOCAL7, SEV_INFO, "snmpd", PIDS["snmpd"],
               f"SNMP_TRAP_LINK_UP: ifIndex.{random.randint(1,48)} ({DEVICE_NAME}): linkUp trap sent")

def gen_mib2d():
    iface = f"ge-0/0/{random.randint(0,47)}"
    return msg(FAC_LOCAL7, SEV_INFO, "mib2d", PIDS["mib2d"],
               f"MIB2D_INFRA_INFO: {iface} input rate {random.randint(1,1000)} Kbps output rate {random.randint(1,1000)} Kbps")

def gen_kernel_message():
    return msg(FAC_KERN, SEV_INFO, "kernel", PIDS["kernel"],
               f"arp: {random.randint(1,3)} duplicate IP address sent from Ethernet address "
               f"{'aa:bb:cc:dd:ee:ff'} and {'aa:bb:cc:dd:ee:00'}")

def gen_bgp_peer():
    peer = f"10.0.0.{random.randint(1,10)}"
    return msg(FAC_LOCAL7, SEV_NOTICE, "rpd", PIDS["rpd"],
               f"BGP_PEER_UP: BGP peer {peer} (Internal AS 65001) is now up, "
               f"{random.randint(100,500)} routes received")

def gen_ntp_sync():
    server = random.choice(["192.168.1.1", "192.168.1.2"])
    offset = round(random.uniform(-0.5, 0.5), 4)
    return msg(FAC_DAEMON, SEV_INFO, "ntpd", random.randint(900, 999),
               f"ntpd[{random.randint(900,999)}]: kernel time sync enabled offset {offset} s from {server}")

def gen_stp_port():
    port = random.choice(state.access_ports)
    vlan = random.choice(state.vlans)
    state_name = random.choice(["FORWARDING", "BLOCKING", "LEARNING"])
    return msg(FAC_LOCAL7, SEV_NOTICE, "eswd", PIDS["eswd"],
               f"L2ALM_STP_PORT_STATE_CHANGE: port {port} in vlan {vlan} changed from Discarding to {state_name}")


# ─────────────────────────────────────────────
#  Weighted message pool
# ─────────────────────────────────────────────
MESSAGE_POOL = [
    (gen_ospf_full,       2),
    (gen_ospf_route_change, 3),
    (gen_ospf_up,         1),
    (gen_if_up,           2),
    (gen_if_down,         2),
    (gen_if_duplex,       3),
    (gen_lacp_bundled,    2),
    (gen_stp_topology,    1),
    (gen_mac_learned,     4),
    (gen_commit,          1),
    (gen_login,           2),
    (gen_login_fail,      1),
    (gen_chassis_temp,    3),
    (gen_chassis_fan,     2),
    (gen_chassis_psu,     1),
    (gen_snmp_trap,       2),
    (gen_mib2d,           3),
    (gen_kernel_message,  1),
    (gen_bgp_peer,        1),
    (gen_ntp_sync,        1),
    (gen_stp_port,        2),
]

POOL = [gen for gen, weight in MESSAGE_POOL for _ in range(weight)]


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────
def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"[SYSLOG] {DEVICE_NAME} → {SYSLOG_HOST}:{SYSLOG_PORT} "
          f"interval={LOG_INTERVAL}s", flush=True)

    while True:
        try:
            generator = random.choice(POOL)
            message   = generator()
            data      = message.encode("utf-8")
            sock.sendto(data, (SYSLOG_HOST, SYSLOG_PORT))
            print(f"[SYSLOG] sent: {message}", flush=True)
        except Exception as exc:
            print(f"[SYSLOG] error: {exc}", flush=True)

        time.sleep(LOG_INTERVAL + random.uniform(-2, 2))


if __name__ == "__main__":
    main()
