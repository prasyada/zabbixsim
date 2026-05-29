#!/usr/bin/env python3
"""
FortiGate FortiOS Syslog Simulator (RFC 3164 / UDP)

Emits realistic FortiOS log messages in the Fortinet key-value log format.
FortiGate sends logs in two styles:
  1. Traditional syslog: <PRI>TIMESTAMP HOSTNAME: KEY=VALUE KEY=VALUE ...
  2. CEF (Common Event Format): optional — not implemented here

FortiOS log types:
  traffic  — forward/local traffic logs (allow/deny)
  event    — system events, VPN, user auth, HA
  utm      — UTM events (IPS, AV, web filter, app control)
  anomaly  — DoS/anomaly detection

Log format (traditional):
  <PRI>MMM DD HH:MM:SS HOSTNAME: date=... time=... logid=... type=... ...

Priorities used by FortiOS:
  facility=16 (local0)  for traffic/event
  facility=23 (local7)  for UTM/security
  severity varies by type

Environment variables:
  DEVICE_NAME     FGT-FW-01
  DEVICE_IP       172.28.0.37
  SYSLOG_HOST     172.28.0.41
  SYSLOG_PORT     514
  LOG_INTERVAL    3
"""

import os
import random
import socket
import time

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────
DEVICE_NAME   = os.environ.get("DEVICE_NAME",   "FGT-FW-01")
DEVICE_IP     = os.environ.get("DEVICE_IP",     "172.28.0.37")
SYSLOG_HOST   = os.environ.get("SYSLOG_HOST",   "172.28.0.41")
SYSLOG_PORT   = int(os.environ.get("SYSLOG_PORT",   "514"))
LOG_INTERVAL  = float(os.environ.get("LOG_INTERVAL", "3"))
SERIAL        = os.environ.get("DEVICE_SERIAL", "FGT100FTK22000001")

FAC_LOCAL0 = 16
FAC_LOCAL7 = 23

SEV_EMERG   = 0
SEV_ALERT   = 1
SEV_CRIT    = 2
SEV_ERR     = 3
SEV_WARNING = 4
SEV_NOTICE  = 5
SEV_INFO    = 6
SEV_DEBUG   = 7

MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]

def ts_syslog():
    t = time.localtime()
    mon = MONTHS[t.tm_mon - 1]
    return f"{mon} {t.tm_mday:2d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"

def ts_forti():
    t = time.localtime()
    return (
        f"date={t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} "
        f"time={t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"
    )

def pri(facility, severity):
    return f"<{facility * 8 + severity}>"

def forti_msg(facility, severity, logid, kv_dict):
    """Build a FortiOS-style syslog message"""
    pairs = " ".join(f'{k}="{v}"' if ' ' in str(v) else f'{k}={v}' for k, v in kv_dict.items())
    header = f"{pri(facility, severity)}{ts_syslog()} {DEVICE_NAME}:"
    return f"{header} {ts_forti()} devname={DEVICE_NAME} devid={SERIAL} logid={logid} {pairs}"


# ─────────────────────────────────────────────
#  Network topology
# ─────────────────────────────────────────────
LAN_HOSTS   = [f"10.0.10.{h}" for h in range(10, 80)]
DMZ_HOSTS   = [f"10.0.30.{h}" for h in range(10, 25)]
INTERNET    = [f"203.0.113.{x}" for x in range(50, 200)] + [f"198.51.100.{x}" for x in range(1, 80)]
VPN_PEERS   = ["198.51.100.20", "198.51.100.21", "203.0.113.30"]
MGMT_HOSTS  = ["192.168.1.1", "192.168.1.5", "192.168.1.10"]
USERS       = ["alice", "bob", "carol", "dave", "svc-backup", "svc-monitor"]
POLICIES    = {"LAN-to-WAN": 1, "LAN-to-DMZ": 2, "WAN-to-DMZ": 3, "DENY-ALL": 4}

def rip(pool):
    return random.choice(pool)

def rand_port():
    return random.randint(1024, 65535)

def rand_mac():
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))

session_id = random.randint(100000, 999999)
def next_session():
    global session_id
    session_id += random.randint(1, 5)
    return session_id

# ─────────────────────────────────────────────
#  Log generators
# ─────────────────────────────────────────────

def log_traffic_forward_allow():
    pol_name = random.choice(["LAN-to-WAN", "LAN-to-DMZ"])
    pol_id   = POLICIES[pol_name]
    src      = rip(LAN_HOSTS)
    dst      = rip(INTERNET) if pol_name == "LAN-to-WAN" else rip(DMZ_HOSTS)
    proto    = random.choice([6, 6, 17])
    sport    = rand_port()
    dport    = random.choice([80, 443, 8080, 53, 3306]) if proto == 6 else random.choice([53, 123, 514])
    duration = random.randint(1, 3600)
    sent     = random.randint(1000, 10_000_000)
    rcvd     = random.randint(1000, 10_000_000)
    return forti_msg(FAC_LOCAL0, SEV_NOTICE, "0000000013", {
        "type": "traffic", "subtype": "forward", "level": "notice",
        "srcip": src, "srcport": sport, "srcintf": "internal1", "srcintfrole": "lan",
        "dstip": dst, "dstport": dport, "dstintf": "wan1", "dstintfrole": "wan",
        "policyid": pol_id, "policyname": pol_name, "poluuid": f"{random.randint(10000,99999)}-xxxx",
        "sessionid": next_session(), "proto": proto,
        "action": "accept", "sentbyte": sent, "rcvdbyte": rcvd,
        "sentpkt": random.randint(10, 1000), "rcvdpkt": random.randint(10, 1000),
        "duration": duration, "service": "HTTPS" if dport == 443 else "HTTP",
        "appid": random.randint(1000, 9999), "appcat": "General.Interest",
        "appname": random.choice(["HTTPS", "HTTP", "DNS", "MySQL"]),
    })

def log_traffic_deny():
    src   = rip(INTERNET)
    dst   = rip(LAN_HOSTS)
    proto = random.choice([6, 17, 1])
    dport = random.choice([23, 3389, 445, 135, 22, 9200, 6379, 27017])
    return forti_msg(FAC_LOCAL0, SEV_WARNING, "0000000020", {
        "type": "traffic", "subtype": "forward", "level": "warning",
        "srcip": src, "srcport": rand_port(), "srcintf": "wan1", "srcintfrole": "wan",
        "dstip": dst, "dstport": dport, "dstintf": "internal1", "dstintfrole": "lan",
        "policyid": 4, "policyname": "DENY-ALL",
        "sessionid": next_session(), "proto": proto,
        "action": "deny", "sentbyte": random.randint(40, 200), "rcvdbyte": 0,
        "sentpkt": random.randint(1, 3), "rcvdpkt": 0,
        "duration": 0, "service": "CUSTOM",
    })

def log_traffic_wan_to_dmz():
    src   = rip(INTERNET)
    dst   = rip(DMZ_HOSTS)
    dport = random.choice([80, 443, 8443])
    sent  = random.randint(200, 500_000)
    rcvd  = random.randint(500, 2_000_000)
    return forti_msg(FAC_LOCAL0, SEV_NOTICE, "0000000013", {
        "type": "traffic", "subtype": "forward", "level": "notice",
        "srcip": src, "srcport": rand_port(), "srcintf": "wan1", "srcintfrole": "wan",
        "dstip": dst, "dstport": dport, "dstintf": "dmz", "dstintfrole": "dmz",
        "policyid": 3, "policyname": "WAN-to-DMZ",
        "sessionid": next_session(), "proto": 6,
        "action": "accept", "sentbyte": sent, "rcvdbyte": rcvd,
        "sentpkt": random.randint(5, 500), "rcvdpkt": random.randint(5, 2000),
        "duration": random.randint(1, 300), "service": "HTTPS",
    })

def log_vpn_tunnel_up():
    peer = rip(VPN_PEERS)
    tun  = random.choice(["VPN-HQ-Branch1", "VPN-HQ-Branch2", "VPN-HQ-DR"])
    return forti_msg(FAC_LOCAL0, SEV_NOTICE, "0101037127", {
        "type": "event", "subtype": "vpn", "level": "notice",
        "action": "tunnel-up", "tunneltype": "ipsec", "tunnelid": random.randint(1, 10),
        "remip": peer, "tunnel": tun, "outintf": "wan1",
        "cookies": f"{random.randint(0,0xFFFFFFFF):08x}/{random.randint(0,0xFFFFFFFF):08x}",
        "msg": f"IPsec phase 1 done for {tun}",
    })

def log_vpn_tunnel_down():
    peer = rip(VPN_PEERS)
    tun  = random.choice(["VPN-HQ-Branch1", "VPN-HQ-Branch2"])
    return forti_msg(FAC_LOCAL0, SEV_WARNING, "0101037130", {
        "type": "event", "subtype": "vpn", "level": "warning",
        "action": "tunnel-down", "tunneltype": "ipsec",
        "remip": peer, "tunnel": tun, "outintf": "wan1",
        "msg": f"IPsec phase 1 terminated for {tun}: DPD timeout",
    })

def log_user_login():
    user = rip(USERS)
    src  = rip(MGMT_HOSTS)
    return forti_msg(FAC_LOCAL0, SEV_INFO, "0100032002", {
        "type": "event", "subtype": "user", "level": "information",
        "action": "login", "user": user, "ui": "ssh",
        "srcip": src, "dstip": DEVICE_IP, "status": "success",
        "msg": f"User {user} logged in successfully from {src}",
    })

def log_user_login_fail():
    user = random.choice(["admin", "guest", "root", "operator", "test"])
    src  = rip(INTERNET)
    return forti_msg(FAC_LOCAL0, SEV_WARNING, "0100032002", {
        "type": "event", "subtype": "user", "level": "warning",
        "action": "login", "user": user, "ui": "ssh",
        "srcip": src, "dstip": DEVICE_IP, "status": "failed",
        "msg": f"User {user} login failed from {src}: wrong credentials",
    })

def log_config_change():
    user  = rip(USERS)
    obj   = random.choice(["firewall.policy", "vpn.ipsec.phase1-interface",
                            "system.interface", "router.static", "antivirus.profile"])
    return forti_msg(FAC_LOCAL0, SEV_INFO, "0100044546", {
        "type": "event", "subtype": "system", "level": "information",
        "action": "change", "user": user, "ui": "ssh",
        "cfgobj": obj, "cfgpath": obj, "cfgattr": "changed",
        "msg": f"Administrator {user} changed {obj}",
    })

def log_ips_detection():
    src  = rip(INTERNET)
    dst  = rip(LAN_HOSTS)
    sig  = random.choice([
        "MS.RDP.RCE.Vulnerability", "HTTP.SQL.Injection", "SSH.Brute.Force",
        "Log4j.RCE.Exploitation", "SMB.EternalBlue", "DNS.Amplification.Attack",
    ])
    sev  = random.choice(["medium", "high", "critical"])
    sev_code = {"medium": SEV_WARNING, "high": SEV_ERR, "critical": SEV_CRIT}[sev]
    return forti_msg(FAC_LOCAL7, sev_code, "0419016384", {
        "type": "utm", "subtype": "ips", "level": sev,
        "srcip": src, "srcport": rand_port(), "srcintf": "wan1",
        "dstip": dst, "dstport": random.choice([80, 443, 445, 3389]), "dstintf": "internal1",
        "policyid": 3, "sessionid": next_session(), "proto": 6,
        "action": "blocked", "attackid": random.randint(10000, 99999),
        "attack": sig, "severity": sev,
        "msg": f"IPS detected {sig} from {src}",
    })

def log_av_detection():
    src      = rip(INTERNET)
    dst      = rip(LAN_HOSTS)
    filename = random.choice(["invoice.exe", "update.zip", "document.pdf.exe", "setup.msi"])
    virus    = random.choice(["EICAR-Test-File", "W32.Trojan.Gen", "Malware.Generic",
                               "Ransomware.Wannacry"])
    return forti_msg(FAC_LOCAL7, SEV_CRIT, "0211008192", {
        "type": "utm", "subtype": "virus", "level": "critical",
        "srcip": src, "dstip": dst, "dstport": 80, "dstintf": "internal1",
        "policyid": 1, "sessionid": next_session(), "proto": 6,
        "action": "blocked", "filename": filename, "virus": virus,
        "profile": "av-profile-default",
        "msg": f"Virus detected: {virus} in {filename} from {src}",
    })

def log_webfilter():
    src      = rip(LAN_HOSTS)
    dst_url  = random.choice(["malware.example.com", "gambling.example.net",
                               "torrent.example.org", "phishing-site.tk"])
    cat      = random.choice(["Malware", "Gambling", "Peer-to-Peer", "Phishing"])
    return forti_msg(FAC_LOCAL7, SEV_WARNING, "0316013056", {
        "type": "utm", "subtype": "webfilter", "level": "warning",
        "srcip": src, "dstip": rip(INTERNET), "dstport": 443,
        "policyid": 1, "sessionid": next_session(), "proto": 6,
        "action": "blocked", "url": f"https://{dst_url}/",
        "catdesc": cat, "hostname": dst_url, "profile": "webfilter-default",
        "msg": f"URL blocked: {dst_url} category {cat}",
    })

def log_ha_event():
    return forti_msg(FAC_LOCAL0, SEV_NOTICE, "0100026001", {
        "type": "event", "subtype": "ha", "level": "notice",
        "action": "ha-sync", "status": "start",
        "msg": "HA config sync started with peer",
    })

def log_system_boot():
    return forti_msg(FAC_LOCAL0, SEV_NOTICE, "0100026002", {
        "type": "event", "subtype": "system", "level": "notice",
        "action": "startup", "status": "success",
        "msg": f"System started, version {os.environ.get('FIRMWARE', 'v7.2.5')}",
    })

def log_cpu_spike():
    cpu = random.randint(80, 98)
    return forti_msg(FAC_LOCAL0, SEV_WARNING, "0100022930", {
        "type": "event", "subtype": "system", "level": "warning",
        "action": "cpu-high", "cpu": cpu,
        "msg": f"CPU usage high: {cpu}%",
    })

def log_ntp():
    server = random.choice(["192.168.1.1", "pool.ntp.org"])
    return forti_msg(FAC_LOCAL0, SEV_INFO, "0100020001", {
        "type": "event", "subtype": "system", "level": "information",
        "action": "ntp-sync", "server": server, "status": "success",
        "msg": f"NTP sync success with {server}",
    })


# ─────────────────────────────────────────────
#  Weighted message pool
# ─────────────────────────────────────────────
MESSAGE_POOL = [
    (log_traffic_forward_allow, 6),
    (log_traffic_deny,          3),
    (log_traffic_wan_to_dmz,    3),
    (log_vpn_tunnel_up,         2),
    (log_vpn_tunnel_down,       1),
    (log_user_login,            2),
    (log_user_login_fail,       1),
    (log_config_change,         1),
    (log_ips_detection,         3),
    (log_av_detection,          1),
    (log_webfilter,             2),
    (log_ha_event,              1),
    (log_cpu_spike,             1),
    (log_ntp,                   1),
]

POOL = [gen for gen, w in MESSAGE_POOL for _ in range(w)]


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
            sock.sendto(message.encode("utf-8"), (SYSLOG_HOST, SYSLOG_PORT))
            print(f"[SYSLOG] {message[:120]}", flush=True)
        except Exception as exc:
            print(f"[SYSLOG] error: {exc}", flush=True)

        time.sleep(LOG_INTERVAL + random.uniform(-1, 1))


if __name__ == "__main__":
    main()
