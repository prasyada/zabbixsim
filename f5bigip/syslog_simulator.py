#!/usr/bin/env python3
"""
F5 BIG-IP LTM Syslog Simulator
Emits realistic F5 BIG-IP syslog messages over UDP (RFC 3164).

F5 message categories:
  tmm       — Traffic Management Microkernel (connection, SSL, iRule events)
  ltm       — Local Traffic Manager (pool member state changes, VS status)
  mcpd      — Master Control Program (config sync, failover, HA)
  tmsh      — TMSH audit log (admin commands)
  monitorlog— Health monitor pass/fail/recovery
  bigip_pem — Policy Enforcement Module (iRule decisions)
  sod       — System Operations Daemon (hardware alerts, reboot)
  chmand    — Chassis Manager Daemon (PSU/fan/temp)

Environment variables:
  DEVICE_NAME       BIG-IP hostname            (default: BIGIP-LTM-01)
  DEVICE_IP         Management IP              (default: 192.168.1.54)
  BIGIP_VERSION     Software version           (default: 16.1.4.1)
  HA_ROLE           active / standby           (default: active)
  SYSLOG_VERSION    3164 or 5424               (default: 3164)
  COLLECTOR_HOST    Syslog server IP           (default: 127.0.0.1)
  COLLECTOR_PORT    Syslog UDP port            (default: 514)
  MIN_INTERVAL      Min seconds between msgs   (default: 2)
  MAX_INTERVAL      Max seconds between msgs   (default: 15)
  BURST_ENABLED     true/false — event bursts  (default: true)
  LOG_LEVEL         debug/info/warning         (default: info)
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
DEVICE_NAME    = os.getenv("DEVICE_NAME",    "BIGIP-LTM-01")
DEVICE_IP      = os.getenv("DEVICE_IP",      "192.168.1.54")
BIGIP_VERSION  = os.getenv("BIGIP_VERSION",  "16.1.4.1")
HA_ROLE        = os.getenv("HA_ROLE",        "active")
SYSLOG_VERSION = int(os.getenv("SYSLOG_VERSION", "3164"))
COLLECTOR_HOST = os.getenv("COLLECTOR_HOST", "127.0.0.1")
COLLECTOR_PORT = int(os.getenv("COLLECTOR_PORT", "514"))
MIN_INTERVAL   = float(os.getenv("MIN_INTERVAL",  "2"))
MAX_INTERVAL   = float(os.getenv("MAX_INTERVAL", "15"))
BURST_ENABLED  = os.getenv("BURST_ENABLED", "true").lower() == "true"
LOG_LEVEL      = os.getenv("LOG_LEVEL", "info").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout
)
log = logging.getLogger("f5-bigip-syslog-sim")

# ─────────────────────────────────────────────
#  Syslog constants
# ─────────────────────────────────────────────
FAC_LOCAL0 = 16   # F5 BIG-IP tmm uses local0
FAC_LOCAL1 = 17   # mcpd / sod use local1
FAC_USER   = 1    # tmsh audit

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
VIPS = [
    "203.0.113.100", "203.0.113.101", "203.0.113.102",
]
VIPS_PORTS = [80, 443, 8443, 9090]

POOL_NAMES = [
    "/Common/pool_http_prod",
    "/Common/pool_https_prod",
    "/Common/pool_api_servers",
    "/Common/pool_ldap_servers",
    "/Common/pool_web_http",
    "/Common/pool_web_https",
    "/Common/pool_app_tier1",
    "/Common/pool_app_tier2",
    "/Common/pool_db_primary",
    "/Common/pool_sip_servers",
]

VS_NAMES = [
    "/Common/vs_http_prod",
    "/Common/vs_https_prod",
    "/Common/vs_api_gateway",
    "/Common/vs_internal_ldap",
    "/Common/vs_web_http",
    "/Common/vs_web_https",
    "/Common/vs_app_tier1",
    "/Common/vs_app_tier2",
    "/Common/vs_db_proxy",
    "/Common/vs_sip_udp",
]

IRULE_NAMES = [
    "/Common/irule_http_redirect",
    "/Common/irule_persistence_cookie",
    "/Common/irule_uri_routing",
    "/Common/irule_xff_insert",
    "/Common/irule_rate_limit",
    "/Common/irule_content_routing",
]

POOL_MEMBERS = [
    ("web-01",  "10.30.10.11"), ("web-02",  "10.30.10.12"),
    ("web-03",  "10.30.10.13"), ("web-04",  "10.30.10.14"),
    ("api-01",  "10.30.10.21"), ("api-02",  "10.30.10.22"),
    ("api-03",  "10.30.10.23"), ("api-04",  "10.30.10.24"),
    ("ldap-01", "10.30.10.31"), ("ldap-02", "10.30.10.32"),
    ("db-01",   "10.30.20.41"), ("db-02",   "10.30.20.42"),
    ("sip-01",  "172.16.30.11"), ("sip-02", "172.16.30.12"),
]

MONITOR_NAMES = ["/Common/http", "/Common/https", "/Common/tcp", "/Common/mysql"]

CLIENT_IPS = [f"203.0.113.{i}" for i in range(1, 80)] + \
             [f"198.51.100.{i}" for i in range(1, 50)]

ADMIN_USERS = ["admin", "netsvc", "monitoring", "automation-user"]
TMSH_CMDS   = [
    "modify ltm pool /Common/pool_http_prod members modify {{ web-04:80 {{ state enabled }} }}",
    "save sys config",
    "run sys failover standby",
    "modify ltm virtual /Common/vs_https_prod enabled",
    "modify ltm virtual /Common/vs_https_prod disabled",
    "delete ltm persistence uie /Common/source_addr",
    "modify sys db ui.advisory.enabled value true",
]

def rand_vip():         return random.choice(VIPS)
def rand_vip_port():    return random.choice(VIPS_PORTS)
def rand_pool():        return random.choice(POOL_NAMES)
def rand_vs():          return random.choice(VS_NAMES)
def rand_member():      return random.choice(POOL_MEMBERS)
def rand_irule():       return random.choice(IRULE_NAMES)
def rand_monitor():     return random.choice(MONITOR_NAMES)
def rand_client():      return random.choice(CLIENT_IPS)
def rand_admin():       return random.choice(ADMIN_USERS)
def rand_port():        return random.randint(1024, 65535)
def rand_tmsh_cmd():    return random.choice(TMSH_CMDS)
def rand_conns():       return random.randint(100, 50000)
def rand_tps():         return random.randint(50, 8000)
def rand_cpu():         return random.randint(5, 85)
def rand_mem_pct():     return random.randint(30, 75)

# ─────────────────────────────────────────────
#  Message templates
# ─────────────────────────────────────────────
# Format: (severity, facility, process_name, template_fn, weight)

def _pool_member_state(up=True):
    node, ip = rand_member()
    pool = rand_pool()
    port = random.choice([80, 443, 8443, 3306, 389])
    state = "up" if up else "down"
    mark  = "available" if up else "not available"
    reason = ("is up" if up
              else random.choice(["Connection refused", "No response from node",
                                  "HTTP error code 503", "TCP timeout"]))
    return (
        f"Pool {pool} member {ip}:{port} ({node}) "
        f"monitor status {state}: {reason}. "
        f"[ {mark} ]"
    )

def _vs_state(enabled=True):
    vs = rand_vs()
    action = "available" if enabled else "unavailable"
    return f"Virtual server {vs} is now {action}."

def _irule_event():
    rule = rand_irule()
    client = rand_client()
    return (
        f"iRule {rule} : "
        f"client_ip={client} client_port={rand_port()} "
        f"vs={rand_vip()}:{rand_vip_port()} event=CLIENT_ACCEPTED"
    )

def _irule_reject():
    rule = rand_irule()
    client = rand_client()
    reason = random.choice(["rate-limit-exceeded", "geo-blocked", "uri-blocked", "bot-detected"])
    return (
        f"iRule {rule} : "
        f"client_ip={client} client_port={rand_port()} "
        f"vs={rand_vip()}:{rand_vip_port()} event=HTTP_REQUEST action=reject reason={reason}"
    )

def _ssl_handshake_error():
    client = rand_client()
    err = random.choice([
        "unsupported version", "handshake failure", "certificate unknown",
        "no shared cipher", "sslv3 alert", "tlsv1 alert decrypt error",
    ])
    return (
        f"01260009:4: Connection error: ssl_hs_rxhello:3174: "
        f"not expecting ServerHello ({client}:{rand_port()} -> {rand_vip()}:443, {err})"
    )

def _conn_log():
    client = rand_client()
    vip    = rand_vip()
    port   = rand_vip_port()
    conns  = rand_conns()
    return (
        f"Connection limit notification: {client}:{rand_port()} -> "
        f"{vip}:{port} [conns={conns}]"
    )

def _mcpd_config_sync():
    peer = random.choice(["BIGIP-LTM-02", "bigip-standby-01"])
    action = random.choice(["requested", "started", "completed", "failed"])
    return f"Configuration sync {action} with peer {peer}."

def _mcpd_failover():
    state = random.choice(["active", "standby", "active (forced)"])
    return f"Failover state: {state}. Current device is now {state}."

def _mcpd_db_var():
    db_key = random.choice([
        "tmm.maxconn", "ui.advisory.color", "net.vlan.allowhardmcast",
        "bigpipe.displayservicenames",
    ])
    val = str(random.randint(0, 1))
    return f"DB variable {db_key} set to {val}"

def _tmsh_audit():
    cmd = rand_tmsh_cmd()
    user = rand_admin()
    result = random.choice(["successful", "failed", "successful"])
    return f"AUDIT - user {user} - hostname {DEVICE_NAME} - transaction #{random.randint(100000,999999)} - command {cmd!r} - {result}"

def _monitor_failed():
    mon = rand_monitor()
    node, ip = rand_member()
    port = random.choice([80, 443, 8443])
    return f"Node {ip}:{port} ({node}) - monitor {mon} failed: No response received"

def _monitor_recovered():
    mon = rand_monitor()
    node, ip = rand_member()
    port = random.choice([80, 443, 8443])
    return f"Node {ip}:{port} ({node}) - monitor {mon} passed: Response received"

def _sod_hardware_alert():
    component = random.choice(["PSU-1 fan", "Chassis Temperature", "Blade power"])
    status    = random.choice(["warning threshold exceeded", "critical threshold", "returned to normal"])
    return f"Hardware alert: {component}: {status}"

def _chmand_fan():
    fan    = random.choice(["Fan tray 1", "Fan tray 2", "Fan tray 3"])
    rpm    = random.randint(4500, 7500)
    status = random.choice(["OK", "Warning: below threshold", "OK"])
    return f"chassis_mgmt: {fan} speed={rpm}RPM status={status}"

def _tmm_stats():
    return (
        f"tmm stats: "
        f"client_cur_conns={rand_conns()} "
        f"server_cur_conns={rand_conns()} "
        f"http_req_rate={rand_tps()} "
        f"ssl_tps={rand_tps()} "
        f"cpu={rand_cpu()}% "
        f"memory_used={rand_mem_pct()}%"
    )

def _pool_conn_limit():
    pool   = rand_pool()
    node, ip = rand_member()
    port   = random.choice([80, 443, 8443])
    limit  = random.randint(1000, 20000)
    cur    = limit + random.randint(1, 500)
    return f"Connection limit {limit} exceeded for {pool} member {ip}:{port} ({node}) [current={cur}]"

def _sys_reboot_notice():
    return f"System preparing for reboot. Reason: {random.choice(['upgrade', 'config change', 'unplanned', 'watchdog'])}"

def _gtm_lb():
    # Only relevant on DNS/GTM, but BIG-IP LTM can log these too if licensed
    vs = rand_vs()
    client = rand_client()
    return f"GTM: DNS request for {vs} from {client}:{rand_port()} lb_method=topology selected_pool={rand_pool()}"

def _persistence_entry():
    client = rand_client()
    node, ip = rand_member()
    persist_type = random.choice(["source_addr", "cookie", "ssl"])
    return (
        f"New {persist_type} persistence entry "
        f"client={client}:{rand_port()} -> member={ip}:{random.choice([80,443])}"
    )

# (severity, facility, process_name, template_fn, weight)
MESSAGE_TEMPLATES = [
    # ── High frequency / normal operations ──────────────────
    (SEV_INFO,    FAC_LOCAL0, "tmm",        _tmm_stats,                  20),
    (SEV_INFO,    FAC_LOCAL0, "tmm",        lambda: _pool_member_state(up=True),  10),
    (SEV_INFO,    FAC_LOCAL0, "tmm",        _irule_event,                15),
    (SEV_INFO,    FAC_LOCAL0, "tmm",        _persistence_entry,          10),
    (SEV_INFO,    FAC_LOCAL0, "tmm",        _conn_log,                   5),
    (SEV_INFO,    FAC_LOCAL0, "ltm",        lambda: _vs_state(True),     3),
    (SEV_INFO,    FAC_LOCAL1, "mcpd",       _mcpd_config_sync,           4),
    (SEV_INFO,    FAC_LOCAL1, "mcpd",       _mcpd_db_var,                3),
    (SEV_INFO,    FAC_USER,   "tmsh",       _tmsh_audit,                 5),
    (SEV_INFO,    FAC_LOCAL0, "tmm",        lambda: _monitor_recovered(), 6),

    # ── Warnings ─────────────────────────────────────────────
    (SEV_WARNING, FAC_LOCAL0, "tmm",        _ssl_handshake_error,        8),
    (SEV_WARNING, FAC_LOCAL0, "tmm",        _irule_reject,               6),
    (SEV_WARNING, FAC_LOCAL0, "tmm",        _pool_conn_limit,            4),
    (SEV_WARNING, FAC_LOCAL0, "ltm",        lambda: _pool_member_state(up=False), 6),
    (SEV_WARNING, FAC_LOCAL0, "ltm",        lambda: _vs_state(False),    2),
    (SEV_WARNING, FAC_LOCAL0, "tmm",        lambda: _monitor_failed(),   5),
    (SEV_WARNING, FAC_LOCAL1, "chmand",     _chmand_fan,                 2),

    # ── Errors ───────────────────────────────────────────────
    (SEV_ERROR,   FAC_LOCAL1, "mcpd",       _mcpd_failover,              2),
    (SEV_ERROR,   FAC_LOCAL1, "sod",        _sod_hardware_alert,         1),
    (SEV_ERROR,   FAC_LOCAL0, "tmm",        lambda: _ssl_handshake_error(), 3),

    # ── Critical / rare ──────────────────────────────────────
    (SEV_CRITICAL, FAC_LOCAL1, "sod",       _sys_reboot_notice,          1),
]

_TEMPLATES_FLAT   = [(sev, fac, proc, fn) for (sev, fac, proc, fn, w) in MESSAGE_TEMPLATES for _ in range(w)]
_TOTAL_WEIGHT     = sum(w for (*_, w) in MESSAGE_TEMPLATES)

# ─────────────────────────────────────────────
#  Syslog sender
# ─────────────────────────────────────────────

def _rfc3164_timestamp() -> str:
    now = datetime.now()
    months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    day = f"{now.day:2d}"
    return f"{months[now.month-1]} {day} {now.strftime('%H:%M:%S')}"

def _rfc5424_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def build_message(sev: int, fac: int, proc: str, body: str) -> bytes:
    priority = pri(fac, sev)
    if SYSLOG_VERSION == 5424:
        ts      = _rfc5424_timestamp()
        msgid   = f"{proc.upper()[:8]}"
        header  = f"<{priority}>1 {ts} {DEVICE_NAME} {proc} - {msgid} - "
    else:
        ts     = _rfc3164_timestamp()
        header = f"<{priority}>{ts} {DEVICE_NAME} {proc}: "
    return (header + body).encode("utf-8", errors="replace")

def send_syslog(sock: socket.socket, sev: int, fac: int, proc: str, body: str):
    msg = build_message(sev, fac, proc, body)
    try:
        sock.sendto(msg, (COLLECTOR_HOST, COLLECTOR_PORT))
        log.debug("[%s] Sent: %s", proc, body[:120])
    except Exception as exc:
        log.warning("Send error: %s", exc)

# ─────────────────────────────────────────────
#  Burst events (pool failover, HA switchover)
# ─────────────────────────────────────────────

def burst_pool_failover(sock: socket.socket):
    """Simulate a pool member going down + recovery."""
    node, ip = rand_member()
    pool  = rand_pool()
    port  = random.choice([80, 443])
    log.info("[BURST] Pool member failover: %s (%s):%d", node, ip, port)
    for _ in range(3):
        send_syslog(sock, SEV_WARNING, FAC_LOCAL0, "ltm",
                    f"Pool {pool} member {ip}:{port} ({node}) monitor status down: No response. [ not available ]")
        time.sleep(0.3)
    # Eventually recovers
    time.sleep(random.uniform(5, 20))
    send_syslog(sock, SEV_INFO, FAC_LOCAL0, "ltm",
                f"Pool {pool} member {ip}:{port} ({node}) monitor status up: is up. [ available ]")

def burst_ha_event(sock: socket.socket):
    """Simulate an HA failover event."""
    log.info("[BURST] HA failover event triggered")
    send_syslog(sock, SEV_WARNING, FAC_LOCAL1, "mcpd",
                "HA status change: peer declared down. Initiating failover.")
    time.sleep(0.5)
    send_syslog(sock, SEV_CRITICAL, FAC_LOCAL1, "mcpd",
                f"Failover state: active. This device ({DEVICE_NAME}) is now ACTIVE.")
    time.sleep(0.5)
    send_syslog(sock, SEV_INFO, FAC_LOCAL1, "mcpd",
                "Failover complete. Configuration synchronized.")

def burst_ssl_alert(sock: socket.socket):
    """Burst of SSL handshake errors (certificate issue or scan)."""
    attacker = rand_client()
    log.info("[BURST] SSL error burst from %s", attacker)
    for _ in range(random.randint(5, 15)):
        err = random.choice(["handshake failure", "no shared cipher", "certificate unknown"])
        send_syslog(sock, SEV_WARNING, FAC_LOCAL0, "tmm",
                    f"01260009:4: Connection error: ssl_hs_rxhello: "
                    f"not expecting ServerHello ({attacker}:{rand_port()} -> {rand_vip()}:443, {err})")
        time.sleep(0.05)

BURST_EVENTS = [
    (burst_pool_failover, 40),
    (burst_ha_event,       5),
    (burst_ssl_alert,     25),
]
_BURST_FLAT = [fn for (fn, w) in BURST_EVENTS for _ in range(w)]

# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────

def main():
    log.info("F5 BIG-IP LTM Syslog Simulator starting — device=%s  ip=%s  version=%s  role=%s",
             DEVICE_NAME, DEVICE_IP, BIGIP_VERSION, HA_ROLE)
    log.info("Collector: %s:%d   syslog_rfc=%d", COLLECTOR_HOST, COLLECTOR_PORT, SYSLOG_VERSION)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    # Startup banner
    send_syslog(sock, SEV_NOTICE, FAC_LOCAL1, "mcpd",
                f"BIG-IP {BIGIP_VERSION} system is up. HA role: {HA_ROLE}. "
                f"Management IP: {DEVICE_IP}")

    burst_counter    = 0
    burst_threshold  = random.randint(40, 80)

    while True:
        sev, fac, proc, fn = random.choice(_TEMPLATES_FLAT)
        try:
            body = fn()
        except Exception as exc:
            log.debug("Template error: %s", exc)
            body = "Internal simulator message"
        send_syslog(sock, sev, fac, proc, body)

        burst_counter += 1
        if BURST_ENABLED and burst_counter >= burst_threshold:
            burst_fn = random.choice(_BURST_FLAT)
            burst_fn(sock)
            burst_counter    = 0
            burst_threshold  = random.randint(40, 80)

        delay = random.uniform(MIN_INTERVAL, MAX_INTERVAL)
        time.sleep(delay)


if __name__ == "__main__":
    main()
