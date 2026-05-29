#!/usr/bin/env python3
"""
Palo Alto Networks NGFW PAN-OS Syslog Simulator (RFC 3164 / UDP)

Emits realistic PAN-OS log messages in the Palo Alto Networks LEEF/syslog format.
PAN-OS sends structured logs in CSV format over syslog:

Log types:
  TRAFFIC  — firewall allow/deny flow records (same fields as NetFlow but text)
  THREAT   — IPS, vulnerability, WildFire, URL filtering, antivirus events
  SYSTEM   — device config changes, HA events, license events, cert renewals
  CONFIG   — administrator actions, commit operations
  GLOBALPROTECT — VPN connect/disconnect, authentication events
  HIP-MATCH — host information profile match/miss events

Format:
  <PRI>MMM DD HH:MM:SS HOSTNAME 1 0 PAN-OS CATEGORY MESSAGE
  where MESSAGE is comma-separated fields per log type

Syslog facilities:
  facility=14 (log alert) — TRAFFIC logs
  facility=16 (local0)    — THREAT / SYSTEM logs
  facility=22 (local6)    — CONFIG / GP logs

Environment variables:
  DEVICE_NAME     PA-NGFW-01
  DEVICE_IP       172.28.0.48
  SYSLOG_HOST     172.28.0.41
  SYSLOG_PORT     514
  LOG_INTERVAL    2
"""

import os
import random
import socket
import time

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────
DEVICE_NAME   = os.environ.get("DEVICE_NAME",   "PA-NGFW-01")
DEVICE_IP     = os.environ.get("DEVICE_IP",     "172.28.0.48")
SYSLOG_HOST   = os.environ.get("SYSLOG_HOST",   "172.28.0.41")
SYSLOG_PORT   = int(os.environ.get("SYSLOG_PORT",   "514"))
LOG_INTERVAL  = float(os.environ.get("LOG_INTERVAL", "2"))
SERIAL        = os.environ.get("DEVICE_SERIAL", "PA3220ABCD1234")

FAC_LOG_ALERT = 14
FAC_LOCAL0    = 16
FAC_LOCAL6    = 22

SEV_EMERG   = 0
SEV_ALERT   = 1
SEV_CRIT    = 2
SEV_ERR     = 3
SEV_WARNING = 4
SEV_NOTICE  = 5
SEV_INFO    = 6
SEV_DEBUG   = 7

MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]

TRUST_HOSTS   = [f"10.0.40.{h}" for h in range(10, 100)]
DMZ_HOSTS     = [f"10.0.50.{h}" for h in range(10, 30)]
INTERNET      = [f"203.0.113.{x}" for x in range(10, 200)] + [f"198.51.100.{x}" for x in range(1, 100)]
GP_VPN_POOL   = [f"10.100.0.{x}" for x in range(10, 254)]
ADMINS        = ["admin", "netops", "secops", "readonly"]
GP_USERS      = [f"user{i}@company.com" for i in range(1, 50)]


def ts_syslog():
    t = time.localtime()
    return f"{MONTHS[t.tm_mon-1]} {t.tm_mday:2d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"

def ts_panos():
    t = time.localtime()
    return f"{t.tm_year:04d}/{t.tm_mon:02d}/{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"

def pri(facility, severity):
    return f"<{facility * 8 + severity}>"

def seq():
    return random.randint(1000000, 9999999)

def rip(pool):
    return random.choice(pool)

def rand_port():
    return random.randint(1024, 65535)

def rand_duration():
    return random.randint(1, 3600)

def rand_bytes():
    return random.randint(100, 50_000_000)

def rand_pkts():
    return random.randint(1, 100_000)


# ─────────────────────────────────────────────
#  PAN-OS log message builders
# ─────────────────────────────────────────────
def log_traffic_allow():
    """TRAFFIC log — security policy allow"""
    src = rip(TRUST_HOSTS)
    dst = rip(INTERNET)
    sport = rand_port()
    dport = random.choice([80, 443, 53, 8080, 8443])
    proto = random.choice(["tcp", "tcp", "tcp", "udp"])
    app   = random.choice(["web-browsing", "ssl", "dns", "office365", "google-base",
                            "youtube", "ms-teams", "zoom", "dropbox", "github"])
    rule  = "Trust-to-Untrust"
    dur   = rand_duration()
    byt   = rand_bytes()
    pkt   = rand_pkts()
    ts    = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "TRAFFIC", "end", "0", "0",
        rule, "vsys1", "trust", "untrust",
        "ethernet1/2", "ethernet1/1", "PAN-LOG-FWD",
        ts, str(seq()), "1", "allow", DEVICE_NAME, "vsys1",
        src, dst, str(sport), str(dport), proto, app,
        str(byt), str(pkt), str(byt // 2), str(pkt // 2), str(dur),
    ])
    header = f"{pri(FAC_LOG_ALERT, SEV_INFO)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_traffic_deny():
    """TRAFFIC log — Deny-All policy drop"""
    src = rip(INTERNET)
    dst = rip(TRUST_HOSTS)
    sport = rand_port()
    dport = random.choice([23, 3389, 445, 8080, 9200, 6379, 27017])
    ts    = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "TRAFFIC", "drop", "0", "0",
        "Deny-All", "vsys1", "untrust", "trust",
        "ethernet1/1", "0", "PAN-LOG-FWD",
        ts, str(seq()), "1", "deny", DEVICE_NAME, "vsys1",
        src, dst, str(sport), str(dport), "tcp", "unknown-tcp",
        str(random.randint(40, 200)), str(random.randint(1, 3)), "0", "0", "0",
    ])
    header = f"{pri(FAC_LOG_ALERT, SEV_NOTICE)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_threat_vulnerability():
    """THREAT log — IPS vulnerability exploit attempt"""
    src  = rip(INTERNET)
    dst  = rip(TRUST_HOSTS)
    cve  = f"CVE-202{random.randint(1,4)}-{random.randint(10000,99999)}"
    sev  = random.choice(["critical", "high", "medium"])
    sig  = random.choice([
        "Palo Alto Networks Vulnerability Research",
        "Apache Log4j Remote Code Execution",
        "MS Exchange ProxyShell RCE",
        "OpenSSL Heartbleed Information Disclosure",
        "Citrix Gateway Authentication Bypass",
        "Spring4Shell Remote Code Execution",
    ])
    ts   = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "THREAT", "vulnerability", "0", "0",
        "Trust-to-Untrust", "vsys1", "untrust", "trust",
        "ethernet1/1", "ethernet1/2", "PAN-LOG-FWD",
        ts, str(seq()), "1", "reset-both", DEVICE_NAME,
        src, dst, str(rand_port()), str(random.choice([80, 443, 8080])),
        "tcp", "web-browsing", cve, sev, sig,
    ])
    header = f"{pri(FAC_LOCAL0, SEV_WARNING)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_threat_wildfire():
    """THREAT log — WildFire malware detection"""
    src      = rip(TRUST_HOSTS)
    verdict  = random.choice(["malware", "grayware", "phishing"])
    filename = random.choice([
        "invoice_2024.pdf.exe", "setup_update.msi", "salary_slip.xlsx.vbs",
        "document_scan.zip", "update_patch.bat", "report_q4.docx.js",
    ])
    ts = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "THREAT", "wildfire-virus", "0", "0",
        "Trust-to-Untrust", "vsys1", "trust", "untrust",
        "ethernet1/2", "ethernet1/1", "PAN-LOG-FWD",
        ts, str(seq()), "1", "block-file", DEVICE_NAME,
        src, rip(INTERNET), str(rand_port()), "443",
        "tcp", "ssl", filename, verdict, "WildFire cloud verdict",
    ])
    header = f"{pri(FAC_LOCAL0, SEV_ERR)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_threat_url():
    """THREAT log — URL category block"""
    src  = rip(TRUST_HOSTS)
    cat  = random.choice(["malware", "phishing", "gambling", "adult", "proxy-avoidance"])
    url  = random.choice([
        "badsite.example.com/payload.exe",
        "phishing-bank.net/login",
        "malware-cdn.ru/dropper",
        "cryptominer.io/mine.js",
    ])
    ts = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "THREAT", "url", "0", "0",
        "Trust-to-Untrust", "vsys1", "trust", "untrust",
        "ethernet1/2", "ethernet1/1", "PAN-LOG-FWD",
        ts, str(seq()), "1", "block-url", DEVICE_NAME,
        src, rip(INTERNET), str(rand_port()), "443",
        "tcp", "ssl", url, cat, "URL Filtering",
    ])
    header = f"{pri(FAC_LOCAL0, SEV_NOTICE)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_globalprotect_connect():
    """GLOBALPROTECT log — VPN user connect"""
    user   = rip(GP_USERS)
    gw     = random.choice(["GP-Gateway-Primary", "GP-Gateway-External"])
    src    = rip(INTERNET)
    vpn_ip = rip(GP_VPN_POOL)
    ts     = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "GLOBALPROTECT", "0", "0", "0",
        user, DEVICE_NAME, "vsys1", "connected",
        gw, src, "4501", vpn_ip, "Windows 11", "6.3.1", "HIP-ok", "sso",
    ])
    header = f"{pri(FAC_LOCAL6, SEV_INFO)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_globalprotect_disconnect():
    """GLOBALPROTECT log — VPN user disconnect"""
    user   = rip(GP_USERS)
    reason = random.choice(["user-logout", "timeout", "keepalive-failed", "network-change"])
    ts     = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "GLOBALPROTECT", "0", "0", "0",
        user, DEVICE_NAME, "vsys1", "disconnected",
        "GP-Gateway-Primary", rip(INTERNET), "4501",
        rip(GP_VPN_POOL), reason,
    ])
    header = f"{pri(FAC_LOCAL6, SEV_NOTICE)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_system_ha():
    """SYSTEM log — HA state change"""
    event = random.choice([
        "HA state changed from passive to active",
        "HA state changed from active to passive",
        "HA sync completed successfully",
        "HA peer heartbeat timeout detected",
        "HA configuration synchronization started",
    ])
    ts = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "SYSTEM", "ha", "0", "0",
        "HA", "vsys1", event,
    ])
    header = f"{pri(FAC_LOCAL0, SEV_NOTICE)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_system_config_commit():
    """SYSTEM log — admin commits config"""
    admin  = rip(ADMINS)
    result = random.choice(["Commit succeeded", "Commit succeeded", "Commit failed"])
    ts     = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "CONFIG", "0", "0", "0",
        admin, DEVICE_NAME, "Web", "vsys1",
        f"Configuration committed by {admin} — {result}",
    ])
    header = f"{pri(FAC_LOCAL6, SEV_INFO)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


def log_system_login():
    """SYSTEM log — admin login/logout"""
    admin  = rip(ADMINS)
    action = random.choice(["login", "logout", "failed-login"])
    method = random.choice(["Web", "CLI", "API"])
    src    = rip(MGMT_HOSTS if action != "login" else INTERNET)
    ts     = ts_panos()
    fields = ",".join([
        "1", ts, SERIAL, "SYSTEM", "auth", "0", "0",
        admin, DEVICE_NAME, method, "vsys1",
        f"Admin {action} from {src} via {method}",
    ])
    sev = SEV_WARNING if action == "failed-login" else SEV_INFO
    header = f"{pri(FAC_LOCAL0, sev)}{ts_syslog()} {DEVICE_NAME} 1 0"
    return f"{header} {fields}"


MGMT_HOSTS = ["192.168.1.1", "192.168.1.10", "192.168.1.48"]

LOG_GENERATORS = [
    (log_traffic_allow,          5),
    (log_traffic_deny,           3),
    (log_threat_vulnerability,   2),
    (log_threat_wildfire,        1),
    (log_threat_url,             2),
    (log_globalprotect_connect,  2),
    (log_globalprotect_disconnect, 1),
    (log_system_ha,              1),
    (log_system_config_commit,   1),
    (log_system_login,           1),
]


def pick_log():
    pool = [g for g, w in LOG_GENERATORS for _ in range(w)]
    return random.choice(pool)()


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"[SYSLOG] {DEVICE_NAME} ({DEVICE_IP}) → {SYSLOG_HOST}:{SYSLOG_PORT} "
          f"interval={LOG_INTERVAL}s", flush=True)

    while True:
        msg = pick_log()
        try:
            sock.sendto(msg.encode("utf-8"), (SYSLOG_HOST, SYSLOG_PORT))
            print(f"[SYSLOG] {msg[:100]}...", flush=True)
        except Exception as exc:
            print(f"[SYSLOG] send error: {exc}", flush=True)
        time.sleep(LOG_INTERVAL)


if __name__ == "__main__":
    main()
