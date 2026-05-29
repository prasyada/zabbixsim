# Multi-Vendor Network Device Simulator

A fully containerized multi-protocol network device simulator for **Cisco Catalyst switches**, **Cisco ASA firewalls**, **Cisco ISR routers**, **Juniper EX4300 switches**, **FortiGate firewalls**, **Palo Alto Networks NGFWs**, and **F5 BIG-IP LTM** load balancers, powered by [snmpsim](https://github.com/etingof/snmpsim). Simulates **SNMP v2c**, **NetFlow v9**, and **Syslog (RFC 3164)** traffic across **45 Docker containers** — no real hardware required. Includes an integrated **Zabbix 7.2 monitoring stack** (4 additional containers) for end-to-end SNMP polling and dashboarding.

> **Simulated device types:** Cisco Catalyst 3850 / 2960X / 4500X switches · Cisco ASA 5525-X / 5545-X firewalls · Cisco ISR 4451-X / ISR 4331 routers · Juniper EX4300-48P / EX4300-24T switches · FortiGate FGT-100F / FGT-200F firewalls · Palo Alto PA-3220 / PA-3260 NGFWs · **F5 BIG-IP 2000s / 4000s LTM (4 pools/16 members · 6 pools/24 members)**

---

## 📁 Project Structure

Each device type is fully self-contained in its own folder — all Dockerfiles, simulators, and the SNMP data generator live together. SNMP data is **baked into the image at build time** (`RUN python generate_snmprec.py ...` in each `Dockerfile`), so no external volume mounts or pre-generated files are needed.

```
snmpsim-docker/
├── docker-compose.yml                # Full stack (45 simulator + 4 Zabbix containers)
├── manage.sh                         # Helper management script
├── .env                              # Collector host / port config
├── diagrams/                         # Network topology diagrams (draw.io + Mermaid)
├── scripts/                          # Utility scripts
│
├── cisco-switch/                     # Cisco Catalyst 3850 / 2960X / 4500X
│   ├── Dockerfile                    # SNMP simulator image (data baked at build)
│   ├── Dockerfile.netflow            # NetFlow v9 exporter image
│   ├── Dockerfile.syslog             # IOS syslog emitter image
│   ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
│   ├── requirements.txt              # Python dependencies (snmpsim)
│   ├── generate_snmprec.py           # Generates device1/2/3.snmprec (~4300/4200/2000 OIDs)
│   ├── netflow_simulator.py          # NetFlow v9 exporter (template ID 256)
│   └── syslog_simulator.py           # IOS/IOS-XE syslog (RFC 3164)
│
├── firewall/                         # Cisco ASA 5525-X / 5545-X
│   ├── Dockerfile                    # SNMP simulator image
│   ├── Dockerfile.netflow            # NetFlow v9 exporter image
│   ├── Dockerfile.syslog             # ASA syslog emitter image
│   ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
│   ├── requirements.txt              # Python dependencies (snmpsim)
│   ├── generate_firewall_snmprec.py  # Generates firewall1/2.snmprec
│   ├── netflow_simulator.py          # NetFlow v9 exporter with FW_EVENT (template ID 257)
│   └── syslog_simulator.py           # ASA syslog emitter (attack/failover bursts)
│
├── router/                           # Cisco ISR 4451-X / ISR 4331
│   ├── Dockerfile                    # SNMP simulator image
│   ├── Dockerfile.netflow            # NetFlow v9 exporter image
│   ├── Dockerfile.syslog             # IOS-XE syslog emitter image
│   ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
│   ├── requirements.txt              # Python dependencies (snmpsim)
│   ├── generate_router_snmprec.py    # Generates router1/2.snmprec
│   ├── netflow_simulator.py          # NetFlow v9 exporter (template ID 258, MPLS)
│   └── syslog_simulator.py           # IOS-XE syslog (OSPF/BGP/MPLS events)
│
├── juniper/                          # Juniper EX4300-48P / EX4300-24T
│   ├── Dockerfile                    # SNMP simulator image
│   ├── Dockerfile.netflow            # NetFlow v9 exporter image
│   ├── Dockerfile.syslog             # JUNOS syslog emitter image
│   ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
│   ├── requirements.txt              # Python dependencies (snmpsim)
│   ├── generate_juniper_snmprec.py   # EX4300-48P: ~2140 OIDs · EX4300-24T: ~1269 OIDs
│   ├── netflow_simulator.py          # NetFlow v9 exporter (template ID 259)
│   └── syslog_simulator.py           # JUNOS syslog (rpd/dcd/chassisd events)
│
├── fortigate/                        # FortiGate FGT-100F / FGT-200F
│   ├── Dockerfile                    # SNMP simulator image
│   ├── Dockerfile.netflow            # NetFlow v9 exporter image
│   ├── Dockerfile.syslog             # FortiOS syslog emitter image
│   ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
│   ├── requirements.txt              # Python dependencies (snmpsim)
│   ├── generate_fortigate_snmprec.py # FGT-100F: ~353 OIDs · FGT-200F: ~376 OIDs
│   ├── netflow_simulator.py          # NetFlow v9 exporter (template ID 260, FW_EVENT)
│   └── syslog_simulator.py           # FortiOS key=value syslog (UTM/VPN/HA events)
│
└── paloalto/                         # Palo Alto PA-3220 / PA-3260
    ├── Dockerfile                    # SNMP simulator image
    ├── Dockerfile.netflow            # NetFlow v9 exporter image
    ├── Dockerfile.syslog             # PAN-OS syslog emitter image
    ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
    ├── requirements.txt              # Python dependencies (snmpsim)
    ├── generate_paloalto_snmprec.py  # PA-3220: ~420 OIDs · PA-3260: ~380 OIDs
    ├── netflow_simulator.py          # NetFlow v9 exporter (template ID 270, FW_EVENT)
    └── syslog_simulator.py           # PAN-OS CSV syslog (TRAFFIC/THREAT/GP/SYSTEM)

└── f5bigip/                          # F5 BIG-IP 2000s / 4000s LTM
    ├── Dockerfile                    # SNMP simulator image (data baked at build)
    ├── Dockerfile.netflow            # NetFlow v9 exporter image
    ├── Dockerfile.syslog             # BIG-IP TMM/LTM syslog emitter image
    ├── entrypoint.sh                 # Selects device profile via $DEVICE_PROFILE
    ├── requirements.txt              # Python dependencies (snmpsim)
    ├── generate_f5bigip_snmprec.py   # bigip1: ~480 OIDs (4 pools/16 members) · bigip2: ~650 OIDs (6 pools/24 members)
    ├── netflow_simulator.py          # NetFlow v9 exporter (templates 257/258: client-side + server-side)
    └── syslog_simulator.py           # BIG-IP TMM/LTM syslog (pool member state, iRule, health monitor)
```

> **How SNMP data works:** Each `Dockerfile` runs `python generate_<device>_snmprec.py --output-dir /usr/local/share/snmpsim/data` during `docker build`. The `entrypoint.sh` then selects the correct profile file (`device1.snmprec`, `firewall2.snmprec`, etc.) based on the `DEVICE_PROFILE` environment variable and copies it to `public.snmprec` before starting `snmpsim-command-responder`. No external files or volume mounts required.

---

## 🖥️ Simulated Devices — All 45 Simulator Containers

### Cisco Catalyst Switches

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `cisco-switch-1` | WS-C3850-48P | Core Switch (PoE, Stack) | SNMP v2c | `1161/udp` | 172.28.0.10 |
| `cisco-switch-2` | WS-C2960X-48FPD-L | Access Switch (PoE+) | SNMP v2c | `1162/udp` | 172.28.0.11 |
| `cisco-switch-3` | WS-C4500X-16 | Distribution Switch (10G) | SNMP v2c | `1163/udp` | 172.28.0.12 |
| `netflow-switch-1` | WS-C3850-48P | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.13 |
| `netflow-switch-2` | WS-C2960X-48FPD-L | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.14 |
| `netflow-switch-3` | WS-C4500X-16 | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.15 |
| `syslog-switch-1` | WS-C3850-48P | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.16 |
| `syslog-switch-2` | WS-C2960X-48FPD-L | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.17 |
| `syslog-switch-3` | WS-C4500X-16 | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.18 |

### Cisco ASA Firewalls

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `cisco-firewall-1` | ASA 5525-X | Edge Firewall (Primary) | SNMP v2c | `1164/udp` | 172.28.0.19 |
| `cisco-firewall-2` | ASA 5545-X | Edge Firewall (Secondary) | SNMP v2c | `1165/udp` | 172.28.0.20 |
| `netflow-firewall-1` | ASA 5525-X | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.21 |
| `netflow-firewall-2` | ASA 5545-X | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.22 |
| `syslog-firewall-1` | ASA 5525-X | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.23 |
| `syslog-firewall-2` | ASA 5545-X | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.24 |

### Cisco ISR Routers

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `cisco-router-1` | ISR 4451-X | WAN Router (OSPF/BGP/WAN) | SNMP v2c | `1166/udp` | 172.28.0.25 |
| `cisco-router-2` | ISR 4331 | WAN Router (OSPF/BGP/MPLS) | SNMP v2c | `1167/udp` | 172.28.0.26 |
| `netflow-router-1` | ISR 4451-X | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.27 |
| `netflow-router-2` | ISR 4331 | NetFlow exporter (MPLS) | NetFlow v9 | → collector:2055 | 172.28.0.28 |
| `syslog-router-1` | ISR 4451-X | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.29 |
| `syslog-router-2` | ISR 4331 | Syslog emitter (MPLS) | Syslog RFC 3164 | → collector:514 | 172.28.0.30 |

### Juniper EX4300 Switches

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `juniper-switch-1` | EX4300-48P | Access Switch (48× GE PoE+ + 4× SFP+) | SNMP v2c | `1168/udp` | 172.28.0.31 |
| `juniper-switch-2` | EX4300-24T | Access Switch (24× GE + 4× SFP+) | SNMP v2c | `1169/udp` | 172.28.0.32 |
| `netflow-juniper-1` | EX4300-48P | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.33 |
| `netflow-juniper-2` | EX4300-24T | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.34 |
| `syslog-juniper-1` | EX4300-48P | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.35 |
| `syslog-juniper-2` | EX4300-24T | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.36 |

### FortiGate Firewalls

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `fortigate-1` | FGT-100F | Edge Firewall (Standalone) | SNMP v2c | `1170/udp` | 172.28.0.37 |
| `fortigate-2` | FGT-200F | Edge Firewall (HA Backup) | SNMP v2c | `1171/udp` | 172.28.0.38 |
| `netflow-fortigate-1` | FGT-100F | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.44 |
| `netflow-fortigate-2` | FGT-200F | NetFlow exporter | NetFlow v9 | → collector:2055 | 172.28.0.45 |
| `syslog-fortigate-1` | FGT-100F | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.46 |
| `syslog-fortigate-2` | FGT-200F | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.47 |

### Palo Alto Networks NGFWs

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `paloalto-1` | PA-3220 | NYC-PA-FW-01 · HA Active · 2 GP gateways | SNMP v2c | `1172/udp` | 172.28.0.48 |
| `paloalto-2` | PA-3260 | NYC-PA-FW-02 · HA Passive · 1 GP gateway | SNMP v2c | `1173/udp` | 172.28.0.49 |
| `netflow-paloalto-1` | PA-3220 | NetFlow exporter (FW_EVENT flows) | NetFlow v9 | → collector:2055 | 172.28.0.50 |
| `netflow-paloalto-2` | PA-3260 | NetFlow exporter (FW_EVENT flows) | NetFlow v9 | → collector:2055 | 172.28.0.51 |
| `syslog-paloalto-1` | PA-3220 | Syslog emitter | PAN-OS CSV | → collector:514 | 172.28.0.52 |
| `syslog-paloalto-2` | PA-3260 | Syslog emitter | PAN-OS CSV | → collector:514 | 172.28.0.53 |

### F5 BIG-IP LTM

| Container | Model | Description | Protocol | Port / Target | IP |
|---|---|---|---|---|---|
| `f5bigip-1` | BIG-IP 2000s | NYC-F5-LTM-01 · 4 pools / 16 members (Active) | SNMP v2c | `1174/udp` | 172.28.0.54 |
| `f5bigip-2` | BIG-IP 4000s | NYC-F5-LTM-02 · 6 pools / 24 members (Active) | SNMP v2c | `1175/udp` | 172.28.0.55 |
| `netflow-f5bigip-1` | BIG-IP 2000s | NetFlow exporter (client + server-side flows) | NetFlow v9 | → collector:2055 | 172.28.0.56 |
| `netflow-f5bigip-2` | BIG-IP 4000s | NetFlow exporter (client + server-side flows) | NetFlow v9 | → collector:2055 | 172.28.0.57 |
| `syslog-f5bigip-1` | BIG-IP 2000s | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.58 |
| `syslog-f5bigip-2` | BIG-IP 4000s | Syslog emitter | Syslog RFC 3164 | → collector:514 | 172.28.0.59 |

All SNMP devices respond to **SNMPv2c** with community string **`public`**.

---

## 🌐 Network Architecture

All containers share the `snmp-net` Docker bridge (`172.28.0.0/24`). NetFlow and Syslog containers push UDP datagrams to an external collector configured in `.env`.

> 📂 **Diagram files** — see [`diagrams/`](diagrams/) folder:
> - [`diagrams/network-topology.drawio`](diagrams/network-topology.drawio) — import into [draw.io / diagrams.net](https://app.diagrams.net) for an interactive topology diagram (2 pages: Network Topology + Docker Container Architecture)
> - [`diagrams/topology.mmd`](diagrams/topology.mmd) — Mermaid source (render with VS Code Mermaid Preview, `mmdc`, or GitHub)

---

### 📊 Interactive Topology Diagram (Mermaid)

```mermaid
%%{init: {'theme': 'default', 'themeVariables': {'primaryColor': '#dae8fc', 'primaryTextColor': '#1a1a2e', 'primaryBorderColor': '#6c8ebf', 'lineColor': '#555', 'secondaryColor': '#d5e8d4', 'tertiaryColor': '#fff2cc'}}}%%
graph TD
    ISP1["☁️ ISP1 / Internet
    AS 65000 · 203.0.113.0/30"]

    ISP2["☁️ ISP2 / Internet
    AS 64999 · 198.51.100.0/30"]

    R1["🔀 NYC-WAN-RTR-01  |  ISR4451-X/K9  |  IOS-XE 16.12.6
    Docker 172.28.0.25  ·  SNMP :1166
    IP 192.168.1.1  ·  Lo 10.0.0.1
    BGP AS 65001  ·  OSPF Area 0"]

    R2["🔀 NYC-WAN-RTR-02  |  ISR4331/K9 ★ MPLS  |  IOS-XE 16.12.5
    Docker 172.28.0.26  ·  SNMP :1167
    IP 192.168.1.2  ·  Lo 10.0.0.2
    BGP AS 65001  ·  OSPF Area 0"]

    FW1["🔥 NYC-ASA-FW-01  ✅ Active  |  ASA 5525-X
    Docker 172.28.0.19  ·  SNMP :1164
    Inside 192.168.1.20  ·  Outside 203.0.113.10"]

    FW2["🔥 NYC-ASA-FW-02  ⏸ Standby  |  ASA 5545-X
    Docker 172.28.0.20  ·  SNMP :1165
    Inside 192.168.1.21  ·  Outside 203.0.113.20"]

    FGT1["🛡️ NYC-FGT-FW-01  ✅ Standalone  |  FGT-100F
    Docker 172.28.0.37  ·  SNMP :1170
    WAN1/WAN2/LAN/DMZ/MGMT  ·  3 IPsec tunnels"]

    FGT2["🛡️ NYC-FGT-FW-02  ⏸ HA Backup  |  FGT-200F
    Docker 172.28.0.38  ·  SNMP :1171
    WAN1/WAN2/LAN/DMZ/MGMT/HA  ·  2 IPsec tunnels"]

    PA1["🔶 NYC-PA-FW-01  ✅ HA Active  |  PA-3220
    Docker 172.28.0.48  ·  SNMP :1172
    Trust→10.0.40.0/24  DMZ→10.0.50.0/24
    PAN-OS 11.1.2  ·  BGP AS 65200"]

    PA2["🔶 NYC-PA-FW-02  🔄 HA Passive  |  PA-3260
    Docker 172.28.0.49  ·  SNMP :1173
    Trust→10.0.41.0/24  DMZ→10.0.51.0/24
    PAN-OS 11.1.2  ·  HA pair of NGFW-01"]

    F5_1["🔴 NYC-F5-LTM-01  ✅ Active  |  BIG-IP 2000s
    Docker 172.28.0.54  ·  SNMP :1174
    VIPs 203.0.113.100-101  ·  4 pools / 16 members
    BIG-IP 16.1.4.1  ·  SSL TPS ~12K"]

    F5_2["🔴 NYC-F5-LTM-02  ✅ Active  |  BIG-IP 4000s
    Docker 172.28.0.55  ·  SNMP :1175
    VIPs 203.0.113.110-112  ·  6 pools / 24 members
    BIG-IP 17.1.1  ·  SSL TPS ~22K"]

    SW_CORE["🖥️ NYC-CORE-SW-01  |  WS-C3850-48P
    Docker 172.28.0.10  ·  SNMP :1161
    IP 192.168.1.10  ·  48-port PoE
    CDP → NYC-WAN-RTR-01 + NYC-ACC-SW-01"]

    SW_ACCESS["🖥️ NYC-ACC-SW-01  |  WS-C2960X-48FPD-L
    Docker 172.28.0.11  ·  SNMP :1162
    IP 192.168.1.11  ·  CDP → NYC-CORE-SW-01"]

    SW_DIST["🖥️ NYC-DIST-SW-01  |  WS-C4500X-16
    Docker 172.28.0.12  ·  SNMP :1163
    IP 192.168.1.12  ·  16× 10GE
    CDP → NYC-WAN-RTR-01 + NYC-WAN-RTR-02"]

    JNX1["🔵 NYC-JNX-SW-01  |  EX4300-48P
    Docker 172.28.0.31  ·  SNMP :1168
    48× GE PoE+ + 4× SFP+  ·  OSPF via IRB
    LLDP → NYC-CORE-SW-01 (xe-0/0/0 + xe-0/0/1)"]

    JNX2["🔵 NYC-JNX-SW-02  |  EX4300-24T
    Docker 172.28.0.32  ·  SNMP :1169
    24× GE + 4× SFP+  ·  OSPF via IRB
    LLDP → NYC-DIST-SW-01 (xe-0/0/0)"]

    COL["📊 NMS Collector
    NetFlow UDP :2055
    Syslog UDP :514"]

    subgraph ZBX["🔍 Zabbix 7.2 Monitoring Stack  ·  172.28.0.40–43"]
        ZBX_DB["🗄️ zabbix-db
        PostgreSQL 16
        172.28.0.40"]

        ZBX_SRV["⚙️ zabbix-server
        Zabbix Server 7.2
        172.28.0.41  ·  :10051
        SNMP Trap :162/udp"]

        ZBX_WEB["🌐 zabbix-web
        Nginx / PHP Frontend
        172.28.0.42
        http://localhost:8081
        Admin / see .env"]

        ZBX_AGT["🤖 zabbix-agent
        Zabbix Agent 2
        172.28.0.43"]

        ZBX_SRV --> ZBX_DB
        ZBX_WEB --> ZBX_SRV
        ZBX_AGT --> ZBX_SRV
    end

    ISP1 -->|"WAN GE0/0/2"| R1
    ISP2 -->|"WAN GE0/0/1"| R2
    R1 <-->|"GE0/0/3 ↔ GE0/0/2  ·  10.1.0.0/30  ·  iBGP + OSPF"| R2
    R1 -->|"GE0/0/0 → Gi1/0/49  ·  CDP + OSPF"| SW_CORE
    R1 -->|"GE0/0/1 → Gi1/0/15  ·  CDP + OSPF"| SW_DIST
    R2 -->|"GE0/0/0 → Gi1/0/16  ·  CDP + OSPF"| SW_DIST
    SW_CORE -->|"Gi1/0/50 → Gi1/0/49  ·  CDP"| SW_ACCESS
    SW_CORE -->|"xe-0/0/0 ← LLDP"| JNX1
    SW_DIST -->|"xe-0/0/0 ← LLDP"| JNX2
    FW1 <-.->|"HA Stateful Failover"| FW2
    FGT1 <-.->|"HA Heartbeat (HA link)"| FGT2
    PA1 <-.->|"HA Active/Passive pair"| PA2
    R1 -.->|"NetFlow tmpl 258 · Syslog LOCAL6"| COL
    R2 -.->|"NetFlow tmpl 258 + MPLS · Syslog LOCAL6"| COL
    FW1 -.->|"NetFlow tmpl 257 FW_EVENT · Syslog LOCAL4"| COL
    FW2 -.->|"NetFlow tmpl 257 FW_EVENT · Syslog LOCAL4"| COL
    SW_CORE -.->|"NetFlow tmpl 256 · Syslog LOCAL7"| COL
    SW_ACCESS -.->|"NetFlow tmpl 256 · Syslog LOCAL7"| COL
    SW_DIST -.->|"NetFlow tmpl 256 · Syslog LOCAL7"| COL
    JNX1 -.->|"NetFlow tmpl 259 · Syslog JUNOS"| COL
    JNX2 -.->|"NetFlow tmpl 259 · Syslog JUNOS"| COL
    FGT1 -.->|"NetFlow tmpl 260 FW_EVENT · FortiOS syslog"| COL
    FGT2 -.->|"NetFlow tmpl 260 FW_EVENT · FortiOS syslog"| COL
    PA1 -.->|"NetFlow tmpl 270 FW_EVENT · PAN-OS CSV syslog"| COL
    PA2 -.->|"NetFlow tmpl 270 FW_EVENT · PAN-OS CSV syslog"| COL
    F5_1 -.->|"NetFlow tmpl 257/258 client+server-side · Syslog LOCAL0"| COL
    F5_2 -.->|"NetFlow tmpl 257/258 client+server-side · Syslog LOCAL0"| COL

    ZBX_SRV ==>|"SNMP v2c poll  community=public"| SW_CORE
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| SW_ACCESS
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| SW_DIST
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| FW1
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| FW2
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| R1
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| R2
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| JNX1
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| JNX2
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| FGT1
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| FGT2
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| PA1
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| PA2
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| F5_1
    ZBX_SRV ==>|"SNMP v2c poll  community=public"| F5_2

    classDef internet   fill:#dae8fc,stroke:#6c8ebf,stroke-width:2px,color:#1a1a2e
    classDef router     fill:#cce5ff,stroke:#004085,stroke-width:2px,color:#1a1a2e
    classDef firewall   fill:#f8d7da,stroke:#721c24,stroke-width:2px,color:#1a1a2e
    classDef cswitch    fill:#d4edda,stroke:#155724,stroke-width:2px,color:#1a1a2e
    classDef jswitch    fill:#d0e8ff,stroke:#1e6090,stroke-width:2px,color:#1a1a2e
    classDef fwfortigate fill:#fde8d0,stroke:#a04000,stroke-width:2px,color:#1a1a2e
    classDef paloalto   fill:#fff0e0,stroke:#c06000,stroke-width:2px,color:#1a1a2e
    classDef f5bigip    fill:#ffe0e0,stroke:#c0392b,stroke-width:2px,color:#1a1a2e
    classDef collector  fill:#fff3cd,stroke:#856404,stroke-width:2px,color:#1a1a2e
    classDef zabbix     fill:#e8d5f5,stroke:#6f42c1,stroke-width:2px,color:#1a1a2e
    class ISP1,ISP2 internet
    class R1,R2 router
    class FW1,FW2 firewall
    class FGT1,FGT2 fwfortigate
    class PA1,PA2 paloalto
    class F5_1,F5_2 f5bigip
    class SW_CORE,SW_ACCESS,SW_DIST cswitch
    class JNX1,JNX2 jswitch
    class COL collector
    class ZBX_DB,ZBX_SRV,ZBX_WEB,ZBX_AGT zabbix
```

---

### 🗺️ ASCII Architecture Overview

```
  ☁️  Internet / ISP1 (AS 65000)              ☁️  Internet / ISP2 (AS 64999)
       203.0.113.0/30                               198.51.100.0/30
              │  GE0/0/2                                   │  GE0/0/1
              ▼                                             ▼
  ┌─────────────────────────┐      10.1.0.0/30   ┌─────────────────────────┐
  │    NYC-WAN-RTR-01       │◄──────GE0/0/3───────│    NYC-WAN-RTR-02       │
  │  Cisco ISR4451-X/K9     │      iBGP+OSPF      │  Cisco ISR4331/K9       │
  │  172.28.0.25 | :1166    │──────GE0/0/2───────►│  172.28.0.26 | :1167    │
  │  192.168.1.1 Lo:10.0.0.1│                     │  192.168.1.2 Lo:10.0.0.2│
  │  BGP AS65001 OSPF Area0 │                     │  BGP AS65001 ★MPLS      │
  └──────┬────────┬─────────┘                     └──────────────┬──────────┘
    GE0/0/0  GE0/0/1                                         GE0/0/0
         │        └─────────────────────────┐                    │
         │    CDP+OSPF                 CDP+OSPF             CDP+OSPF
         ▼                                  ▼                    ▼
  ┌──────────────────┐            ┌──────────────────────────────────────┐
  │  NYC-CORE-SW-01  │            │         NYC-DIST-SW-01               │
  │  WS-C3850-48P    │            │        WS-C4500X-16                  │
  │  172.28.0.10     │            │        172.28.0.12 | :1163           │
  │  :1161 | 48×PoE  │            │        Gi1/0/15←R1  Gi1/0/16←R2    │
  │ Gi1/0/49←R1      │            └──────────────┬───────────────────────┘
  └──────┬───────────┘                            │  LLDP
    Gi1/0/50                                 xe-0/0/0
         │  CDP                                   ▼
    Gi1/0/49                       ┌──────────────────────┐
         ▼                         │  NYC-JNX-SW-02        │
  ┌──────────────────┐             │  Juniper EX4300-24T   │
  │  NYC-ACC-SW-01   │             │  172.28.0.32 | :1169  │
  │  WS-C2960X-48FPD │             │  24× GE + 4× SFP+    │
  │  172.28.0.11     │             └──────────────────────┘
  │  :1162 | 48×PoE+ │
  └──────────────────┘
         ▲  LLDP  (xe-0/0/0)
  ┌──────────────────────┐
  │  NYC-JNX-SW-01        │
  │  Juniper EX4300-48P   │
  │  172.28.0.31 | :1168  │
  │  48× GE PoE+ + 4×SFP+│
  └──────────────────────┘

  ┌───────────────────────┐     ┌───────────────────────┐
  │    NYC-ASA-FW-01      │◄───►│    NYC-ASA-FW-02      │
  │  Cisco ASA 5525-X     │  HA │  Cisco ASA 5545-X     │
  │  172.28.0.19 | :1164  │Fail │  172.28.0.20 | :1165  │
  │  Inside: 192.168.1.20 │over │  Inside: 192.168.1.21 │
  │  Outside:203.0.113.10 │     │  Outside:203.0.113.20 │
  │  ACTIVE               │     │  STANDBY              │
  └───────────────────────┘     └───────────────────────┘

  ┌───────────────────────┐     ┌───────────────────────┐
  │    NYC-FGT-FW-01      │◄───►│    NYC-FGT-FW-02      │
  │  FortiGate FGT-100F   │  HA │  FortiGate FGT-200F   │
  │  172.28.0.37 | :1170  │Sync │  172.28.0.38 | :1171  │
  │  WAN1/WAN2/LAN/DMZ    │     │  WAN1/WAN2/LAN/DMZ    │
  │  3 IPsec tunnels      │     │  2 IPsec tunnels+HA   │
  │  STANDALONE           │     │  HA BACKUP            │
  └───────────────────────┘     └───────────────────────┘

  ─────────────── Docker Network: snmp-net  172.28.0.0/24 ────────────────

  15 SNMP simulators + 15 NetFlow exporters + 15 Syslog generators = 45 containers
  + Zabbix 7.2 stack (PostgreSQL + Server + Web + Agent)             =  4 containers
  ─────────────────────────────────────────────────────────────────────────────────
  Total: 49 containers on snmp-net 172.28.0.0/24

  NetFlow / Syslog → COLLECTOR_HOST (from .env) :2055 / :514
```

### 🔌 Port Connections — CDP / LLDP Bidirectional Topology

#### Cisco CDP Links

| Link | Device A (NYC name) | Port A | Device B (NYC name) | Port B | Subnet / Protocol | Verified |
|------|---------------------|--------|---------------------|--------|-------------------|----------|
| Core↔Router1   | NYC-CORE-SW-01  | Gi1/0/49  | NYC-WAN-RTR-01  | GE0/0/0  | 192.168.1.0/24 · OSPF Area 0   | ✅ CDP both sides |
| Dist↔Router1   | NYC-DIST-SW-01  | Gi1/0/15  | NYC-WAN-RTR-01  | GE0/0/1  | 192.168.1.0/24 · OSPF Area 0   | ✅ CDP both sides |
| Dist↔Router2   | NYC-DIST-SW-01  | Gi1/0/16  | NYC-WAN-RTR-02  | GE0/0/0  | 192.168.1.0/24 · OSPF Area 0   | ✅ CDP both sides |
| Core↔Access    | NYC-CORE-SW-01  | Gi1/0/50  | NYC-ACC-SW-01   | Gi1/0/49 | L2 trunk (VLANs)               | ✅ CDP both sides |
| R1↔R2 P2P      | NYC-WAN-RTR-01  | GE0/0/3   | NYC-WAN-RTR-02  | GE0/0/2  | 10.1.0.0/30 · iBGP + OSPF     | ✅ CDP both sides |
| R1↔ISP1 WAN    | NYC-WAN-RTR-01  | GE0/0/2   | ISP1-GW         | —        | 203.0.113.0/30 · eBGP AS65000  | — external |
| R2↔ISP2 WAN    | NYC-WAN-RTR-02  | GE0/0/1   | ISP2-GW         | —        | 198.51.100.0/30 · eBGP AS64999 | — external |

#### Juniper LLDP Links

| Link | Device A (NYC name) | Port A (local) | Device B (NYC name) | Port B (remote) | Subnet / Protocol | Verified |
|------|---------------------|----------------|---------------------|-----------------|-------------------|----------|
| JNX-SW-01↔Core | NYC-JNX-SW-01 | xe-0/0/0 (idx 49) | NYC-CORE-SW-01 | Te1/0/49 | 192.168.1.0/24 · OSPF via IRB | ✅ LLDP |
| JNX-SW-01↔Core | NYC-JNX-SW-01 | xe-0/0/1 (idx 50) | NYC-CORE-SW-01 | Te1/0/50 | 192.168.1.0/24 · uplink LAG   | ✅ LLDP |
| JNX-SW-02↔Dist | NYC-JNX-SW-02 | xe-0/0/0 (idx 25) | NYC-DIST-SW-01 | Te1/0/25 | 192.168.1.0/24 · OSPF via IRB | ✅ LLDP |

#### HA / Out-of-Band Links (no CDP/LLDP — dedicated HA ports)

| Link | Device A (NYC name) | Device B (NYC name) | Protocol | Notes |
|------|---------------------|---------------------|----------|-------|
| ASA HA Failover   | NYC-ASA-FW-01 (Active)   | NYC-ASA-FW-02 (Standby)   | Stateful HA      | Dedicated failover link — not in CDP |
| FortiGate HA Sync | NYC-FGT-FW-01 (Primary)  | NYC-FGT-FW-02 (HA Backup) | HA Heartbeat     | Dedicated HA link — not in CDP |
| PA HA Sync        | NYC-PA-FW-01 (HA Active) | NYC-PA-FW-02 (HA Passive) | HA Active/Passive | HA3/HA4 ports — not in CDP |

#### Upstream L3 Interfaces (Firewall / NGFW / LTM — no CDP peers simulated)

| Device (NYC name) | Interface     | IP              | Connected To           | Notes                       |
|-------------------|---------------|-----------------|------------------------|-----------------------------|
| NYC-ASA-FW-01     | outside (GE0/2) | 203.0.113.10  | ISP upstream           | Edge firewall — Active      |
| NYC-ASA-FW-01     | inside  (GE0/0) | 192.168.1.20  | LAN segment            | Trust zone                  |
| NYC-ASA-FW-02     | outside (GE0/2) | 203.0.113.20  | ISP upstream           | Edge firewall — Standby     |
| NYC-ASA-FW-02     | inside  (GE0/0) | 192.168.1.21  | LAN segment            | Trust zone                  |
| NYC-FGT-FW-01     | wan1            | 203.0.113.10  | ISP1                   | 3 IPsec VPN tunnels         |
| NYC-FGT-FW-01     | internal1       | 10.0.10.1     | LAN 10.0.10.0/24       | Standalone                  |
| NYC-FGT-FW-01     | dmz             | 10.0.30.1     | DMZ 10.0.30.0/24       |                             |
| NYC-FGT-FW-02     | wan1            | 203.0.113.20  | ISP2                   | HA pair of NYC-FGT-FW-01    |
| NYC-FGT-FW-02     | internal1       | 10.0.20.1     | LAN 10.0.20.0/24       | HA Backup                   |
| NYC-PA-FW-01      | untrust         | 203.0.113.50  | ISP upstream           | HA Active · 2 GP gateways · BGP AS65200 |
| NYC-PA-FW-01      | trust           | 10.0.40.1     | Trust 10.0.40.0/24     |                             |
| NYC-PA-FW-01      | dmz             | 10.0.50.1     | DMZ 10.0.50.0/24       |                             |
| NYC-PA-FW-02      | untrust         | 203.0.113.51  | ISP upstream           | HA Passive                  |
| NYC-PA-FW-02      | trust           | 10.0.41.1     | Trust 10.0.41.0/24     |                             |
| NYC-F5-LTM-01     | external self   | 203.0.113.30  | External VLAN          | VIPs 203.0.113.100–101 · 4 pools / 16 members |
| NYC-F5-LTM-01     | internal self   | 10.30.10.254  | Internal VLAN          | BIG-IP 16.1.4.1             |
| NYC-F5-LTM-02     | external self   | 203.0.113.31  | External VLAN          | VIPs 203.0.113.110–112 · 6 pools / 24 members |
| NYC-F5-LTM-02     | internal self   | 10.30.20.254  | Internal VLAN          | BIG-IP 17.1.1               |

### 🐳 Container Map

```
snmp-net  172.28.0.0/24
│
├── Cisco Catalyst Switches
│   ├── cisco-switch-1    172.28.0.10  :1161/udp   ← SNMP polls   (NYC-CORE-SW-01)
│   ├── cisco-switch-2    172.28.0.11  :1162/udp   ← SNMP polls   (NYC-ACC-SW-01)
│   ├── cisco-switch-3    172.28.0.12  :1163/udp   ← SNMP polls   (NYC-DIST-SW-01)
│   ├── netflow-switch-1  172.28.0.13  → COLLECTOR:2055  (NetFlow v9, tmpl 256)
│   ├── netflow-switch-2  172.28.0.14  → COLLECTOR:2055  (NetFlow v9, tmpl 256)
│   ├── netflow-switch-3  172.28.0.15  → COLLECTOR:2055  (NetFlow v9, tmpl 256)
│   ├── syslog-switch-1   172.28.0.16  → COLLECTOR:514   (Syslog LOCAL7)
│   ├── syslog-switch-2   172.28.0.17  → COLLECTOR:514   (Syslog LOCAL7)
│   └── syslog-switch-3   172.28.0.18  → COLLECTOR:514   (Syslog LOCAL7)
│
├── Cisco ASA Firewalls
│   ├── cisco-firewall-1   172.28.0.19  :1164/udp  ← SNMP polls   (NYC-ASA-FW-01 Active)
│   ├── cisco-firewall-2   172.28.0.20  :1165/udp  ← SNMP polls   (NYC-ASA-FW-02 Standby)
│   ├── netflow-firewall-1 172.28.0.21  → COLLECTOR:2055  (NetFlow v9, tmpl 257 + FW_EVENT)
│   ├── netflow-firewall-2 172.28.0.22  → COLLECTOR:2055  (NetFlow v9, tmpl 257 + FW_EVENT)
│   ├── syslog-firewall-1  172.28.0.23  → COLLECTOR:514   (Syslog LOCAL4, attack bursts)
│   └── syslog-firewall-2  172.28.0.24  → COLLECTOR:514   (Syslog LOCAL4, attack bursts)
│
├── Cisco ISR Routers
│   ├── cisco-router-1    172.28.0.25  :1166/udp   ← SNMP polls   (NYC-WAN-RTR-01)
│   ├── cisco-router-2    172.28.0.26  :1167/udp   ← SNMP polls   (NYC-WAN-RTR-02)
│   ├── netflow-router-1  172.28.0.27  → COLLECTOR:2055  (NetFlow v9, tmpl 258)
│   ├── netflow-router-2  172.28.0.28  → COLLECTOR:2055  (NetFlow v9, tmpl 258 + MPLS)
│   ├── syslog-router-1   172.28.0.29  → COLLECTOR:514   (Syslog LOCAL6, OSPF/BGP)
│   └── syslog-router-2   172.28.0.30  → COLLECTOR:514   (Syslog LOCAL6, MPLS/LDP)
│
├── Juniper EX4300 Switches
│   ├── juniper-switch-1  172.28.0.31  :1168/udp   ← SNMP polls   (NYC-JNX-SW-01, EX4300-48P)
│   ├── juniper-switch-2  172.28.0.32  :1169/udp   ← SNMP polls   (NYC-JNX-SW-02, EX4300-24T)
│   ├── netflow-juniper-1 172.28.0.33  → COLLECTOR:2055  (NetFlow v9, tmpl 259)
│   ├── netflow-juniper-2 172.28.0.34  → COLLECTOR:2055  (NetFlow v9, tmpl 259)
│   ├── syslog-juniper-1  172.28.0.35  → COLLECTOR:514   (Syslog JUNOS, rpd/chassisd)
│   └── syslog-juniper-2  172.28.0.36  → COLLECTOR:514   (Syslog JUNOS, rpd/chassisd)
│
├── FortiGate Firewalls
│   ├── fortigate-1        172.28.0.37  :1170/udp   ← SNMP polls   (NYC-FGT-FW-01, FGT-100F)
│   ├── fortigate-2        172.28.0.38  :1171/udp   ← SNMP polls   (NYC-FGT-FW-02, FGT-200F)
│   ├── netflow-fortigate-1 172.28.0.44 → COLLECTOR:2055  (NetFlow v9, tmpl 260 + FW_EVENT)
│   ├── netflow-fortigate-2 172.28.0.45 → COLLECTOR:2055  (NetFlow v9, tmpl 260 + FW_EVENT)
│   ├── syslog-fortigate-1  172.28.0.46 → COLLECTOR:514   (FortiOS key=value, UTM/VPN/HA)
│   └── syslog-fortigate-2  172.28.0.47 → COLLECTOR:514   (FortiOS key=value, UTM/VPN/HA)
│
├── Palo Alto Networks NGFWs
│   ├── paloalto-1         172.28.0.48  :1172/udp   ← SNMP polls   (NYC-PA-FW-01, PA-3220 HA active)
│   ├── paloalto-2         172.28.0.49  :1173/udp   ← SNMP polls   (NYC-PA-FW-02, PA-3260 HA passive)
│   ├── netflow-paloalto-1  172.28.0.50 → COLLECTOR:2055  (NetFlow v9, tmpl 270 + FW_EVENT)
│   ├── netflow-paloalto-2  172.28.0.51 → COLLECTOR:2055  (NetFlow v9, tmpl 270 + FW_EVENT)
│   ├── syslog-paloalto-1   172.28.0.52 → COLLECTOR:514   (PAN-OS CSV, TRAFFIC/THREAT/GP/SYSTEM)
│   └── syslog-paloalto-2   172.28.0.53 → COLLECTOR:514   (PAN-OS CSV, TRAFFIC/THREAT/GP/SYSTEM)
│
├── F5 BIG-IP LTM
│   ├── f5bigip-1          172.28.0.54  :1174/udp   ← SNMP polls   (NYC-F5-LTM-01, BIG-IP 2000s, 4 pools/16 members)
│   ├── f5bigip-2          172.28.0.55  :1175/udp   ← SNMP polls   (NYC-F5-LTM-02, BIG-IP 4000s, 6 pools/24 members)
│   ├── netflow-f5bigip-1  172.28.0.56  → COLLECTOR:2055  (NetFlow v9, tmpl 257/258 client+server-side)
│   ├── netflow-f5bigip-2  172.28.0.57  → COLLECTOR:2055  (NetFlow v9, tmpl 257/258 client+server-side)
│   ├── syslog-f5bigip-1   172.28.0.58  → COLLECTOR:514   (Syslog LOCAL0, TMM/LTM pool member / iRule)
│   └── syslog-f5bigip-2   172.28.0.59  → COLLECTOR:514   (Syslog LOCAL0, TMM/LTM pool member / iRule)
│
└── Zabbix 7.2 Monitoring Stack
    ├── zabbix-db         172.28.0.40               (PostgreSQL 16 — Zabbix backend)
    ├── zabbix-server     172.28.0.41  :10051/tcp    (Zabbix Server 7.2 — SNMP poller)
    │                                  :162/udp      (SNMP trap receiver)
    ├── zabbix-web        172.28.0.42  → http://localhost:8081  (Nginx/PHP UI — Admin/zabbix)
    └── zabbix-agent      172.28.0.43               (Zabbix Agent 2)
```

---

## 🚀 Quick Start

### 1. Configure your collector
Edit `.env` with the IP of your NetFlow/Syslog receiver:
```bash
COLLECTOR_HOST=192.168.1.100   # your collector IP
NETFLOW_PORT=2055
SYSLOG_PORT=514
```
> **Linux tip:** find your host IP with `ip route | awk '/default/ {print $3}'`

### 2. Generate SNMP data (first time)
```bash
# Switches
python3 generate_snmprec.py --output-dir ./snmp_data

# Firewalls and Routers run inside Docker automatically on first start
```
> Or use the Docker profile: `docker compose --profile generate up snmp-data-generator`

### 3. Build all images
```bash
docker compose build
```

### 4. Start all 45 simulator containers
```bash
docker compose up -d
```

### 5. Verify health
```bash
docker compose ps
# All SNMP containers should show "(healthy)"
```

### Using manage.sh (convenience wrapper)
```bash
chmod +x manage.sh
./manage.sh start               # start ALL 45 simulator containers
./manage.sh test                # SNMP test all 15 devices (ports 1161-1175)
./manage.sh status              # show all endpoints and test commands
./manage.sh oids                # list all MIB groups by device type
./manage.sh stop                # stop all containers
./manage.sh restart             # restart all containers
./manage.sh generate            # regenerate switch SNMP data
./manage.sh logs [name]         # tail logs (optionally filter by container name)

# Start by device type
./manage.sh start-switches      # 9 containers (switch SNMP + NetFlow + Syslog)
./manage.sh start-firewalls     # 6 containers (ASA SNMP + NetFlow + Syslog)
./manage.sh start-routers       # 6 containers (router SNMP + NetFlow + Syslog)
./manage.sh start-juniper       # 6 containers (Juniper SNMP + NetFlow + Syslog)
./manage.sh start-fortigate     # 6 containers (FortiGate SNMP + NetFlow + Syslog)
./manage.sh start-paloalto      # 6 containers (Palo Alto SNMP + NetFlow + Syslog)
./manage.sh start-f5bigip       # 6 containers (F5 BIG-IP SNMP + NetFlow + Syslog)

# Start by protocol
./manage.sh start-snmp          # all 15 SNMP containers only
./manage.sh start-netflow       # all 15 NetFlow containers only
./manage.sh start-syslog        # all 15 Syslog containers only

  # Capture
./manage.sh test-netflow [port]   # capture NetFlow with tcpdump (default: 2055)
./manage.sh test-syslog [port]    # capture Syslog with tcpdump (default: 514)
```

---

## � Zabbix 7.2 — Connecting & Monitoring Devices

### Stack Overview

| Container | Image | Role | Address |
|---|---|---|---|
| `zabbix-db` | `postgres:16-alpine` | PostgreSQL 16 backend | `172.28.0.40` |
| `zabbix-server` | `zabbix-server-pgsql:ubuntu-7.2-latest` | Polling engine + SNMP trap receiver | `172.28.0.41` · `:10051/tcp` · `:162/udp` |
| `zabbix-web` | `zabbix-web-nginx-pgsql:ubuntu-7.2-latest` | Nginx/PHP-FPM UI | `172.28.0.42` · **http://localhost:8081** |
| `zabbix-agent` | `zabbix-agent2:ubuntu-7.2-latest` | Agent monitoring the Zabbix host | `172.28.0.43` |

### 1. Access the Web UI

```
URL:       http://localhost:8081
Username:  Admin
Password:  <configured in .env — default on first start: see Zabbix docs>
```

> **WSL2 / remote host tip:** replace `localhost` with the host machine's IP address — e.g. `http://192.168.1.100:8081`

Verify the stack is healthy before logging in:
```bash
docker compose ps zabbix-db zabbix-server zabbix-web zabbix-agent
# All four should show "healthy" or "Up"
```

---

### 2. Add Simulated Devices as Hosts

All 15 SNMP simulator containers are reachable from `zabbix-server` at their fixed `172.28.0.x` IPs on **port 161 UDP** with community **`public`**.

#### Step-by-step in the Web UI

1. Go to **Configuration → Hosts → Create host**
2. Fill in the **Host** tab:

| Field | Value |
|---|---|
| **Host name** | e.g. `NYC-CORE-SW-01` |
| **Visible name** | e.g. `Cisco Catalyst 3850 — NYC-CORE-SW-01` |
| **Groups** | Add to `Network devices` (or create a new group) |
| **Interfaces → SNMP** | Click **Add** → choose **SNMP** → IP: `172.28.0.10` · Port: `161` |

3. Switch to the **Templates** tab → link one of the templates below
4. Switch to the **Macros** tab → set `{$SNMP_COMMUNITY}` = `public`
5. Click **Add**

#### Device → IP → Recommended Zabbix Template

| Device | Container | IP | Port | Zabbix Template |
|---|---|---|---|---|
| NYC-CORE-SW-01 (Catalyst 3850) | `cisco-switch-1` | `172.28.0.10` | 161 | `Cisco IOS SNMP` |
| NYC-ACC-SW-01 (Catalyst 2960X) | `cisco-switch-2` | `172.28.0.11` | 161 | `Cisco IOS SNMP` |
| NYC-DIST-SW-01 (Catalyst 4500X) | `cisco-switch-3` | `172.28.0.12` | 161 | `Cisco IOS SNMP` |
| NYC-ASA-FW-01 (ASA 5525-X) | `cisco-firewall-1` | `172.28.0.19` | 161 | `Cisco ASA by SNMP` |
| NYC-ASA-FW-02 (ASA 5545-X) | `cisco-firewall-2` | `172.28.0.20` | 161 | `Cisco ASA by SNMP` |
| NYC-WAN-RTR-01 (ISR 4451-X) | `cisco-router-1` | `172.28.0.25` | 161 | `Cisco IOS by SNMP` |
| NYC-WAN-RTR-02 (ISR 4331) | `cisco-router-2` | `172.28.0.26` | 161 | `Cisco IOS by SNMP` |
| NYC-JNX-SW-01 (EX4300-48P) | `juniper-switch-1` | `172.28.0.31` | 161 | `Juniper IOS SNMP` |
| NYC-JNX-SW-02 (EX4300-24T) | `juniper-switch-2` | `172.28.0.32` | 161 | `Juniper IOS SNMP` |
| NYC-FGT-FW-01 (FGT-100F) | `fortigate-1` | `172.28.0.37` | 161 | `Fortinet FortiGate by SNMP` |
| NYC-FGT-FW-02 (FGT-200F) | `fortigate-2` | `172.28.0.38` | 161 | `Fortinet FortiGate by SNMP` |
| NYC-PA-FW-01 (PA-3220) | `paloalto-1` | `172.28.0.48` | 161 | `Palo Alto PANOS by SNMP` |
| NYC-PA-FW-02 (PA-3260) | `paloalto-2` | `172.28.0.49` | 161 | `Palo Alto PANOS by SNMP` |
| NYC-F5-LTM-01 (BIG-IP 2000s) | `f5bigip-1` | `172.28.0.54` | 161 | `F5 BIG-IP LTM by SNMP` |
| NYC-F5-LTM-02 (BIG-IP 4000s) | `f5bigip-2` | `172.28.0.55` | 161 | `F5 BIG-IP LTM by SNMP` |

> **Template tip:** built-in Zabbix 7.2 templates are found under **Configuration → Templates** — search for `Cisco`, `Juniper`, `Fortinet`, or `Palo Alto`. If a vendor template is missing, import it from the [Zabbix template library](https://www.zabbix.com/integrations).

---

### 3. SNMP Interface Configuration (per host)

When adding the SNMP interface, use these settings:

| Setting | Value |
|---|---|
| **IP address** | `172.28.0.x` (see table above) |
| **Port** | `161` |
| **SNMP version** | `SNMPv2c` |
| **SNMP community** | `public` (or set macro `{$SNMP_COMMUNITY}` = `public`) |
| **Use bulk requests** | ✅ Enabled |

> To set the community globally for all hosts: **Administration → General → Macros** → add `{$SNMP_COMMUNITY}` = `public`

---

### 4. Import Devices via Zabbix API (bulk add all 15 hosts)

Save this as `zabbix_add_hosts.sh` and run it after the stack starts:

```bash
#!/usr/bin/env bash
# ── Zabbix 7.2 API — bulk-add all 15 SNMP simulator hosts ──────────────────
ZABBIX_URL="http://localhost:8081/api_jsonrpc.php"
USER="Admin"
PASS="<your-zabbix-password>"

# 1. Authenticate
TOKEN=$(curl -s -X POST "$ZABBIX_URL" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"user.login\",
       \"params\":{\"username\":\"$USER\",\"password\":\"$PASS\"},
       \"id\":1}" | python3 -c "import sys,json; print(json.load(sys.stdin)['result'])")
echo "Token: $TOKEN"

# 2. Get groupid for "Network devices" (or use 4 = default "Discovered hosts")
GROUPID=$(curl -s -X POST "$ZABBIX_URL" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"hostgroup.get\",
       \"params\":{\"filter\":{\"name\":[\"Network devices\"]}},
       \"auth\":\"$TOKEN\",\"id\":2}" | python3 -c \
  "import sys,json; g=json.load(sys.stdin)['result']; print(g[0]['groupid'] if g else '4')")

# 3. Helper — add one host
add_host() {
  local name=$1 ip=$2 visible=$3
  curl -s -X POST "$ZABBIX_URL" \
    -H "Content-Type: application/json" \
    -d "{\"jsonrpc\":\"2.0\",\"method\":\"host.create\",
         \"params\":{
           \"host\":\"$name\",
           \"name\":\"$visible\",
           \"groups\":[{\"groupid\":\"$GROUPID\"}],
           \"interfaces\":[{\"type\":2,\"main\":1,\"useip\":1,
             \"ip\":\"$ip\",\"dns\":\"\",\"port\":\"161\",
             \"details\":{\"version\":2,\"community\":\"public\",\"bulk\":1}}]
         },
         \"auth\":\"$TOKEN\",\"id\":3}" | python3 -c \
    "import sys,json; r=json.load(sys.stdin); print('Added $name →', r.get('result',r.get('error')))"
}

# 4. Add all 15 devices
add_host "NYC-CORE-SW-01"   "172.28.0.10" "Cisco Catalyst 3850 — NYC-CORE-SW-01"
add_host "NYC-ACC-SW-01" "172.28.0.11" "Cisco Catalyst 2960X — NYC-ACC-SW-01"
add_host "NYC-DIST-SW-01"   "172.28.0.12" "Cisco Catalyst 4500X — NYC-DIST-SW-01"
add_host "NYC-ASA-FW-01"    "172.28.0.19" "Cisco ASA 5525-X — NYC-ASA-FW-01"
add_host "NYC-ASA-FW-02"    "172.28.0.20" "Cisco ASA 5545-X — NYC-ASA-FW-02"
add_host "NYC-WAN-RTR-01"    "172.28.0.25" "Cisco ISR 4451-X — NYC-WAN-RTR-01"
add_host "NYC-WAN-RTR-02"    "172.28.0.26" "Cisco ISR 4331 — NYC-WAN-RTR-02"
add_host "NYC-JNX-SW-01"    "172.28.0.31" "Juniper EX4300-48P — NYC-JNX-SW-01"
add_host "NYC-JNX-SW-02"    "172.28.0.32" "Juniper EX4300-24T — NYC-JNX-SW-02"
add_host "NYC-FGT-FW-01"    "172.28.0.37" "FortiGate FGT-100F — NYC-FGT-FW-01"
add_host "NYC-FGT-FW-02"    "172.28.0.38" "FortiGate FGT-200F — NYC-FGT-FW-02"
add_host "NYC-PA-FW-01"   "172.28.0.48" "Palo Alto PA-3220 — NYC-PA-FW-01"
add_host "NYC-PA-FW-02"   "172.28.0.49" "Palo Alto PA-3260 — NYC-PA-FW-02"
add_host "NYC-F5-LTM-01" "172.28.0.54" "F5 BIG-IP 2000s — NYC-F5-LTM-01"
add_host "NYC-F5-LTM-02" "172.28.0.55" "F5 BIG-IP 4000s — NYC-F5-LTM-02"

echo "Done — check http://localhost:8081/zabbix/hosts.php"
```

```bash
chmod +x zabbix_add_hosts.sh
./zabbix_add_hosts.sh
```

---

### 5. Verify SNMP Connectivity from Zabbix

After adding hosts, confirm Zabbix can reach each simulator:

```bash
# Test from inside the zabbix-server container
docker exec zabbix-server snmpget -v2c -c public 172.28.0.10:161 1.3.6.1.2.1.1.5.0  # NYC-CORE-SW-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.19:161 1.3.6.1.2.1.1.5.0  # NYC-ASA-FW-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.25:161 1.3.6.1.2.1.1.5.0  # NYC-WAN-RTR-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.31:161 1.3.6.1.2.1.1.5.0  # NYC-JNX-SW-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.37:161 1.3.6.1.2.1.1.5.0  # NYC-FGT-FW-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.48:161 1.3.6.1.2.1.1.5.0  # NYC-PA-FW-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.49:161 1.3.6.1.2.1.1.5.0  # NYC-PA-FW-02
docker exec zabbix-server snmpget -v2c -c public 172.28.0.54:161 1.3.6.1.2.1.1.5.0  # NYC-F5-LTM-01
docker exec zabbix-server snmpget -v2c -c public 172.28.0.55:161 1.3.6.1.2.1.1.5.0  # NYC-F5-LTM-02

# Or force an SNMP check for a specific host from the UI:
# Monitoring → Hosts → [hostname] → Check now (on any SNMP item)
```

In the UI, navigate to **Monitoring → Hosts** — each device should show:
- **Availability**: green SNMP icon 🟢
- **Latest data**: populated with interface counters, CPU, memory etc.

---

### 6. Configure NetFlow / Syslog Reception in Zabbix

The NetFlow and Syslog containers send to `COLLECTOR_HOST` (set in `.env`). To receive them **in Zabbix**:

#### Syslog → Zabbix SNMP Trap / Syslog item
```bash
# Point syslog containers at the Zabbix server IP
# Edit .env:
COLLECTOR_HOST=172.28.0.41    # zabbix-server container IP
SYSLOG_PORT=514

# Restart all syslog containers to pick up new target
docker compose up -d syslog-switch-1 syslog-switch-2 syslog-switch-3 \
                    syslog-firewall-1 syslog-firewall-2 \
                    syslog-router-1 syslog-router-2 \
                    syslog-juniper-1 syslog-juniper-2 \
                    syslog-fortigate-1 syslog-fortigate-2 \
                    syslog-paloalto-1 syslog-paloalto-2 \
                    syslog-f5bigip-1 syslog-f5bigip-2
```

Then in Zabbix UI: **Configuration → Hosts → [device] → Items → Create item**:
- **Type**: `Zabbix trapper` or use the **Syslog** media type
- Alternatively use **Administration → Media types → Syslog** for log forwarding

#### NetFlow — external collector
Zabbix does not natively parse NetFlow. Point `COLLECTOR_HOST` to a dedicated NetFlow collector (ntopng, nfdump, Graylog) and use Zabbix **External checks** or **HTTP agent** items to pull aggregated metrics from that collector's API.

---

### 7. Zabbix Server Environment Variables (`.env` overrides)

| Variable | Default | Description |
|---|---|---|
| `ZABBIX_DB_NAME` | `zabbix` | PostgreSQL database name |
| `ZABBIX_DB_USER` | `zabbix` | PostgreSQL username |
| `ZABBIX_DB_PASSWORD` | `<set-in-.env>` | PostgreSQL password — **always set a strong value** |
| `TZ` | `UTC` | Timezone for the web UI (e.g. `America/New_York`, `Europe/London`) |

Set them in `.env` before starting the stack:
```bash
ZABBIX_DB_PASSWORD=<your-strong-password>
TZ=America/Chicago
```

---

### 8. Useful Zabbix UI Navigation

| Task | Path |
|---|---|
| View all hosts & SNMP status | **Monitoring → Hosts** |
| View latest SNMP metric values | **Monitoring → Hosts → [host] → Latest data** |
| View graphs (CPU, interfaces) | **Monitoring → Hosts → [host] → Graphs** |
| View active problems / alerts | **Monitoring → Problems** |
| Create a dashboard | **Monitoring → Dashboards → Create dashboard** |
| Add SNMP host manually | **Configuration → Hosts → Create host** |
| Import a template | **Configuration → Templates → Import** |
| Check SNMP trap log | **Monitoring → Latest data** → filter by host, `snmptrap` key |
| View Zabbix server logs | `docker logs -f zabbix-server` |

---

## 📡 Switch SNMP — Covered MIBs (26)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **RFC1213 System MIB** | `1.3.6.1.2.1.1.*` | sysDescr, sysName, sysLocation, sysUpTime, sysContact |
| **IF-MIB** (RFC 2863) | `1.3.6.1.2.1.2.*` | ifDescr, ifSpeed, ifOperStatus, ifInOctets, ifOutOctets, errors |
| **IF-MIB Extended** | `1.3.6.1.2.1.31.1.1.1.*` | ifHCIn/OutOctets (64-bit), ifAlias, ifName, ifHighSpeed |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | IP addressing, routing table, forwarding counters |
| **TCP-MIB** | `1.3.6.1.2.1.6.*` | TCP connections, segments, retransmits |
| **UDP-MIB** | `1.3.6.1.2.1.7.*` | UDP datagrams, errors |
| **SNMP-MIB** | `1.3.6.1.2.1.11.*` | SNMP engine request/response counters |
| **BRIDGE-MIB (STP)** | `1.3.6.1.2.1.17.*` | Spanning Tree priority, root, port states |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, linecards, PSU, fans, SFPs (serial/model/hw) |
| **EtherLike-MIB** | `1.3.6.1.2.1.10.7.*` | CRC errors, collisions, duplex mode |
| **RMON-MIB** | `1.3.6.1.2.1.16.*` | RMON statistics, packet size distribution |
| **LLDP-MIB** | `1.0.8802.1.1.2.*` | LLDP neighbors, capabilities, port info |
| **OSPF-MIB** | `1.3.6.1.2.1.14.*` | OSPF router ID, LSA counts, area info |
| **BGP4-MIB** | `1.3.6.1.2.1.15.*` | BGP local AS, peers |
| **CISCO-VTP-MIB** | `1.3.6.1.4.1.9.9.46.*` | VLAN names, states, VTP domain info |
| **CISCO-CDP-MIB** | `1.3.6.1.4.1.9.9.23.*` | CDP neighbors, capabilities, IOS versions |
| **CISCO-ENVMON-MIB** | `1.3.6.1.4.1.9.9.13.*` | Temperature (°C), voltage, fan, power supply status |
| **CISCO-PROCESS-MIB** | `1.3.6.1.4.1.9.9.109.*` | CPU % (5s/1m/5m), per-process stats |
| **CISCO-MEMORY-POOL-MIB** | `1.3.6.1.4.1.9.9.48.*` | Processor & I/O memory used/free |
| **CISCO-POE-EXT-MIB** | `1.3.6.1.4.1.9.9.402.*` | Per-port PoE delivery, class, budget |
| **CISCO-PORT-SECURITY-MIB** | `1.3.6.1.4.1.9.9.315.*` | Port security, max addrs, violations |
| **CISCO-STACKWISE-MIB** | `1.3.6.1.4.1.9.9.500.*` | Stack members, roles, serial numbers |
| **CISCO-CBQoS-MIB** | `1.3.6.1.4.1.9.9.166.*` | Policy maps, class maps, drop counters |
| **CISCO-NTP-MIB** | `1.3.6.1.4.1.9.9.168.*` | NTP sync status, stratum, reference |
| **CISCO-SYSLOG-MIB** | `1.3.6.1.4.1.9.9.41.*` | Syslog severity, message counts |
| **CISCO-FLASH-MIB** | `1.3.6.1.4.1.9.9.10.*` | Flash size, IOS image filename, availability |

---

## 🔥 Firewall SNMP — Covered MIBs (15)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **System MIB** | `1.3.6.1.2.1.1.*` | sysDescr (ASA model), sysName, sysObjectID, sysUpTime |
| **IF-MIB** | `1.3.6.1.2.1.2.*` | outside/inside/dmz/mgmt/failover interfaces |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | ipAddrTable per interface |
| **SNMP-MIB** | `1.3.6.1.2.1.11.*` | SNMP engine counters |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, CPU module, PSU, fan tray |
| **CISCO-PROCESS-MIB** | `1.3.6.1.4.1.9.9.109.*` | CPU % (oscillating 28–35%) |
| **CISCO-MEMORY-POOL-MIB** | `1.3.6.1.4.1.9.9.48.*` | 8 GB total, ~3.5 GB free (oscillating) |
| **CISCO-ENVMON-MIB** | `1.3.6.1.4.1.9.9.13.*` | 3 temp sensors, 3 fans, 2 PSUs, +5V/+3.3V/+12V |
| **CISCO-FIREWALL-MIB** | `1.3.6.1.4.1.9.9.147.*` | TCP/UDP/ICMP connections, currentActive, halfOpen, maxActive |
| **CISCO-IP-NAT-MIB** | `1.3.6.1.4.1.9.9.266.*` | NAT xlate count (oscillating) |
| **CISCO-IPSEC-FLOW-MONITOR-MIB** | `1.3.6.1.4.1.9.9.171.*` | IKE globals, IPSec globals, per-tunnel stats |
| **CISCO-REMOTE-ACCESS-MONITOR-MIB** | `1.3.6.1.4.1.9.9.392.*` | AnyConnect / SSL VPN session counts |
| **Failover MIB** | `1.3.6.1.4.1.9.9.147.1.1.*` | Primary/Secondary role, sync state |
| **CISCO-ACL-MIB** | `1.3.6.1.4.1.9.9.278.*` | ACL names, per-rule permit/deny hit counters (426 OIDs) |
| **CISCO-FIREWALL-POLICY-MIB** | `1.3.6.1.4.1.9.9.491.*` | MPF service-policy, class-map match/drop counters (170 OIDs) |

### ASA Device Profiles

| Container | Model | Hostname | Inside IP | Outside IP | VPN Tunnels | Max Connections |
|---|---|---|---|---|---|---|
| `cisco-firewall-1` | ASA 5525-X | NYC-ASA-FW-01 | 192.168.1.20 | 203.0.113.10 | 45 | 62,000 |
| `cisco-firewall-2` | ASA 5545-X | NYC-ASA-FW-02 | 192.168.1.21 | 203.0.113.20 | 72 | 95,000 |

---

## 🔀 Router SNMP — Covered MIBs (15)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **System MIB** | `1.3.6.1.2.1.1.*` | sysDescr (IOS XE), sysName, sysObjectID, sysUpTime |
| **IF-MIB** | `1.3.6.1.2.1.2.*` | GE0/0/0–3 + Loopback0 interfaces, speed, status |
| **IF-MIB Extended** | `1.3.6.1.2.1.31.1.1.1.*` | HC counters, ifAlias, ifName |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | IP addressing, routing table, forwarding |
| **SNMP-MIB** | `1.3.6.1.2.1.11.*` | SNMP engine counters |
| **OSPF-MIB** | `1.3.6.1.2.1.14.*` | OSPF adjacencies, LSA table, interface table, area info |
| **BGP4-MIB** | `1.3.6.1.2.1.15.*` | iBGP peer state (established), prefix counts |
| **MPLS-LSR-MIB** | `1.3.6.1.2.1.10.166.*` | MPLS LSP table, label bindings (NYC-WAN-RTR-02 only) |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, CPU module, PSU, NIM modules |
| **CISCO-PROCESS-MIB** | `1.3.6.1.4.1.9.9.109.*` | CPU % (oscillating) |
| **CISCO-MEMORY-POOL-MIB** | `1.3.6.1.4.1.9.9.48.*` | Memory used/free (oscillating) |
| **CISCO-ENVMON-MIB** | `1.3.6.1.4.1.9.9.13.*` | Temperature, fan, power supply |
| **CISCO-CDP-MIB** | `1.3.6.1.4.1.9.9.23.*` | Switch + router CDP neighbors (live topology) |
| **CISCO-CEF-MIB** | `1.3.6.1.4.1.9.9.492.*` | CEF forwarding table entries |
| **CISCO-NTP-MIB** | `1.3.6.1.4.1.9.9.168.*` | NTP sync status |
| **CISCO-FLASH-MIB** | `1.3.6.1.4.1.9.9.10.*` | Flash size, IOS-XE image |

### ISR Device Profiles

| Container | Model | Hostname | Mgmt IP | Loopback | WAN IP | BGP AS | MPLS |
|---|---|---|---|---|---|---|---|
| `cisco-router-1` | ISR 4451-X/K9 | NYC-WAN-RTR-01 | 192.168.1.1 | 10.0.0.1 | 203.0.113.1 | 65001 | No |
| `cisco-router-2` | ISR 4331/K9 | NYC-WAN-RTR-02 | 192.168.1.2 | 10.0.0.2 | 198.51.100.1 | 65001 | Yes |

---

## 🔵 Juniper Switch SNMP — Covered MIBs (14)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **System MIB** | `1.3.6.1.2.1.1.*` | sysDescr (JUNOS version), sysName, sysObjectID (`1.3.6.1.4.1.2636.1.1.1.2.137`), sysUpTime |
| **IF-MIB** | `1.3.6.1.2.1.2.*` | ge-0/0/* + xe-0/0/* interfaces, speed, status, counters |
| **IF-MIB Extended** | `1.3.6.1.2.1.31.1.1.1.*` | ifHCIn/OutOctets (64-bit), ifAlias, ifName, ifHighSpeed |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | IP addressing (IRB), routing table |
| **SNMP-MIB** | `1.3.6.1.2.1.11.*` | SNMP engine counters |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, RE, FPCs, PICs, fans, PSUs |
| **LLDP-MIB** | `1.0.8802.1.1.2.*` | LLDP neighbors (uplinks to NYC-CORE-SW-01 / NYC-DIST-SW-01) |
| **OSPF-MIB** | `1.3.6.1.2.1.14.*` | OSPF adjacencies via IRB interface |
| **JUNIPER-MIB** | `1.3.6.1.4.1.2636.*` | jnxBoxDescr, jnxBoxSerialNo, jnxBoxRevision |
| **JUNIPER-CHASSIS-MIB** | `1.3.6.1.4.1.2636.3.1.*` | jnxOperatingTable (RE0 CPU/mem/temp), jnxFruTable (4 FRUs) |
| **JUNIPER-FAN-MIB** | `1.3.6.1.4.1.2636.3.1.6.*` | jnxFanTable — fan RPM (dynamic sin oscillation) |
| **JUNIPER-PSU-MIB** | `1.3.6.1.4.1.2636.3.1.14.*` | jnxPowerSupplyTable — PSU state & wattage |
| **JUNIPER-DOM-MIB** | `1.3.6.1.4.1.2636.3.60.*` | Optical diagnostics (TX/RX power, temp) for xe-0/0/* uplinks |
| **JUNIPER-ALARM-MIB** | `1.3.6.1.4.1.2636.3.4.*` | jnxAlarmState, jnxYellowAlarmCount, jnxRedAlarmCount |

### Juniper Device Profiles

| Container | Model | Hostname | Ports | OSPF | LLDP Neighbor | OID Count |
|---|---|---|---|---|---|---|
| `juniper-switch-1` | EX4300-48P | NYC-JNX-SW-01 | 48× GE PoE+ + 4× SFP+ | Area 0 via IRB | NYC-CORE-SW-01 | ~2140 |
| `juniper-switch-2` | EX4300-24T | NYC-JNX-SW-02 | 24× GE + 4× SFP+ | Area 0 via IRB | NYC-DIST-SW-01 | ~1269 |

---

## 🛡️ FortiGate SNMP — Covered MIBs (10)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **System MIB** | `1.3.6.1.2.1.1.*` | sysDescr (FortiOS version), sysName, sysObjectID (`1.3.6.1.4.1.12356.101.1.1`), sysUpTime |
| **IF-MIB** | `1.3.6.1.2.1.2.*` | WAN1/WAN2/LAN/DMZ/MGMT (+ HA link on FGT-200F) |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | ipAddrTable per interface |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, CPU, PSU |
| **FORTINET-FORTIGATE-MIB (System)** | `1.3.6.1.4.1.12356.101.4.1.*` | fgSysCpuUsage, fgSysMemUsage, fgSysSessionCount, fgSysSessionRate, fgSysDiskUsage (all dynamic sin), fgNpuTable |
| **FORTINET-FORTIGATE-MIB (VPN)** | `1.3.6.1.4.1.12356.101.12.2.*` | fgVpnTunEntTable — per-tunnel bytes/packets/status, fgVpnSslStats |
| **FORTINET-FORTIGATE-MIB (Firewall)** | `1.3.6.1.4.1.12356.101.5.1.2.*` | fgFwPolTable — policy hit/byte counters (4 policies) |
| **FORTINET-FORTIGATE-MIB (IPS/AV)** | `1.3.6.1.4.1.12356.101.9.2.*` / `.8.2.*` | fgIps detection/block counters · fgAv scan/virus counters |
| **FORTINET-FORTIGATE-MIB (HA)** | `1.3.6.1.4.1.12356.101.13.*` | fgHaSystemMode (standalone vs AP-cluster), fgHaStatsTable |
| **FORTINET-FORTIGATE-MIB (Log)** | `1.3.6.1.4.1.12356.101.16.1.*` | fgLogEventCount, fgLogTrafficCount, fgLogVirusCount, fgLogIntrusionCount |

### FortiGate Device Profiles

| Container | Model | Hostname | HA Mode | IPsec Tunnels | VPN SSL | OID Count |
|---|---|---|---|---|---|---|
| `fortigate-1` | FGT-100F | NYC-FGT-FW-01 | Standalone | 3 tunnels | Active sessions | ~353 |
| `fortigate-2` | FGT-200F | NYC-FGT-FW-02 | HA Backup (A-P cluster) | 2 tunnels + HA link | Active sessions | ~376 |

---

## � Palo Alto Networks NGFW SNMP — Covered MIBs (12)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **System MIB** | `1.3.6.1.2.1.1.*` | sysDescr (PAN-OS version), sysName, sysObjectID (`1.3.6.1.4.1.25461.1.1.x`), sysUpTime |
| **IF-MIB** | `1.3.6.1.2.1.2.*` | ethernet1/1 (untrust), ethernet1/2 (trust), ethernet1/3 (DMZ), ethernet1/4 (HA), mgmt |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | ipAddrTable per interface, forwarding counters |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, dual PSU |
| **OSPF-MIB** | `1.3.6.1.2.1.14.*` | OSPF router ID, neighbor table (NGFW-01 only) |
| **BGP4-MIB** | `1.3.6.1.2.1.15.*` | BGP local AS 65100, peer table (1 peer per device) |
| **PANW-COMMON-MIB (System)** | `1.3.6.1.4.1.25461.2.1.2.1.*` | panSysCpuUtilMgmt, panSysCpuUtilData, panSysMemUsage/Avail (KB), panSysDiskUsage/Avail, panSysVsysCount, panSysHAState, temperature sensors, fan RPM |
| **PANW-COMMON-MIB (Session)** | `1.3.6.1.4.1.25461.2.1.2.3.*` | panSessionMax (500K), panSessionActive, panSessionActiveTcp/Udp/ICMP, panSessionActiveSslProxy, panSessionUtilization %, panSessionThroughput (Kbps), panSessionConnectedGP |
| **PANW-COMMON-MIB (GlobalProtect)** | `1.3.6.1.4.1.25461.2.1.2.5.*` | panGPGatewayTable — gateway name, current users, max users, total users |
| **PANW-COMMON-MIB (Vsys)** | `1.3.6.1.4.1.25461.2.1.2.14.*` | panVsysTable — per-vsys session count, session max, CPU utilization (vsys1 + vsys2) |
| **PANW-COMMON-MIB (Threat)** | `1.3.6.1.4.1.25461.2.1.2.9.*` | panThreatCount, panThreatCVE, panUrlCount, panWildfireSubmissions, panWildfireMalware, IPS/URL/WF signature versions |
| **PANW-COMMON-MIB (HA)** | `1.3.6.1.4.1.25461.2.1.2.6.*` | panHAMode (active-passive), panHAState (1=active/2=passive), panHAPeerState, link/path monitoring, config sync status |

### Palo Alto Device Profiles

| Container | Model | Hostname | HA State | GP Gateways | BGP Peer | OID Count |
|---|---|---|---|---|---|---|
| `paloalto-1` | PA-3220 | NYC-PA-FW-01 | Active | 2 gateways (primary + external) | AS 65200 | ~420 |
| `paloalto-2` | PA-3260 | NYC-PA-FW-02 | Passive | 1 gateway (backup) | AS 65201 | ~380 |


---

## 🔴 F5 BIG-IP LTM SNMP — Covered MIBs (10)

| MIB | OID Prefix | Data Points |
|---|---|---|
| **System MIB** | `1.3.6.1.2.1.1.*` | sysDescr (BIG-IP version string), sysName, sysObjectID (`1.3.6.1.4.1.3375.2.1.3.4.x`), sysUpTime |
| **IF-MIB** | `1.3.6.1.2.1.2.*` | internal/external/HA/management interfaces — speed, status, counters |
| **IP-MIB** | `1.3.6.1.2.1.4.*` | ipAddrTable per self-IP (external, internal, HA, SNAT pool) |
| **ENTITY-MIB** | `1.3.6.1.2.1.47.*` | Chassis, 4 TMMs, dual PSU, fan tray |
| **F5-BIGIP-SYSTEM-MIB (Product)** | `1.3.6.1.4.1.3375.2.1.1.*` | sysProduct (platform/version/build), sysAttrProductName, sysAttrFailoverStatus (1=active) |
| **F5-BIGIP-SYSTEM-MIB (Global Stats)** | `1.3.6.1.4.1.3375.2.1.2.1.*` | sysGlobalStats: SSL TPS, client-side connections, server-side connections, throughput (Kbps) — all dynamic sin oscillation |
| **F5-BIGIP-SYSTEM-MIB (TMM)** | `1.3.6.1.4.1.3375.2.1.7.*` | sysMultiHostTable — per-TMM CPU %, memory used/free, connection table size |
| **F5-BIGIP-LOCAL-MIB (Pool)** | `1.3.6.1.4.1.3375.2.2.5.1.*` / `.5.6.*` | ltmPoolTable (availability, LB method, member count, monitor) · ltmPoolStatTable (curConns, maxConns, bytes in/out) |
| **F5-BIGIP-LOCAL-MIB (Pool Member)** | `1.3.6.1.4.1.3375.2.2.5.3.*` | ltmPoolMemberTable (address, port, state, monitor status) · ltmPoolMbrStatTable (per-member curConns, bytes in/out) |
| **F5-BIGIP-LOCAL-MIB (Virtual Server)** | `1.3.6.1.4.1.3375.2.2.10.1.*` / `.10.2.*` | ltmVirtualServTable (VIP address, port, pool, state) · ltmVirtualServStatTable (clientsideCurConns, clientsideTotConns, bytes in/out) |

### F5 BIG-IP Device Profiles

| Container | Model | Hostname | Platform | Version | VIPs | Pools | Members |
|---|---|---|---|---|---|---|---|
| `f5bigip-1` | BIG-IP 2000s | NYC-F5-LTM-01 | C113 | 16.1.4.1 | 203.0.113.100–101 | 4 | 16 |
| `f5bigip-2` | BIG-IP 4000s | NYC-F5-LTM-02 | C114 | 17.1.1 | 203.0.113.110–112 | 6 | 24 |

---

## �📊 Dynamic Metrics

All SNMP metrics are **live-changing** using the snmpsim `numeric` variation module:

| Metric | Behavior |
|---|---|
| **sysUpTime** | Monotonically increasing timeticks |
| **Interface counters** (ifInOctets, ifOutOctets, HC) | Incrementing counters (simulated traffic) |
| **CPU utilization** | Sine-wave oscillation (switches: 15–40%, firewalls: 28–35%, routers: 20–45%, Juniper RE0: 8–25%, FortiGate: 15–60%, Palo Alto mgmt: 15–40%, data: 20–55%) |
| **Memory free** | Sine-wave oscillation around a base value |
| **Temperature sensors** | Sine-wave oscillation (switches: 35–45°C, firewalls: 42–58°C, routers: 38–52°C, Juniper RE0: 40–55°C, Palo Alto CPU0: 47–57°C) |
| **NAT xlate count** | Oscillating (FW1: ~8,500, FW2: ~12,000) |
| **VPN tunnel stats** | Incrementing bytes/packets (ASA tunnels + FortiGate IPsec tunnels) |
| **OSPF LSA count** | Slowly incrementing |
| **BGP prefix count** | Oscillating (±5 prefixes) |
| **Error counters** | Slowly incrementing |
| **FortiGate session count** | Sine-wave oscillation (FGT-100F: ~45,000, FGT-200F: ~85,000) |
| **FortiGate session rate** | Sine-wave oscillation |
| **Juniper fan RPM** | Sine-wave oscillation per fan tray |
| **FortiGate IPS/AV counters** | Slowly incrementing detection/block counts |
| **Palo Alto session count** | Sine-wave oscillation (PA-3220: ~60–200K active sessions, utilization %) |
| **Palo Alto throughput** | Sine-wave oscillation (Kbps, ~220–380 Kbps band) |
| **Palo Alto GP users** | Sine-wave oscillation per gateway (primary: ~20–150, external: ~5–50) |
| **Palo Alto WildFire submissions** | Slowly incrementing |
| **Palo Alto fan RPM** | Sine-wave oscillation (FanTray1/2: ~4300–4700 RPM) |
| **F5 BIG-IP SSL TPS** | Sine-wave oscillation (BIG-IP 2000s NYC-F5-LTM-01: ~8,000–15,000 TPS · BIG-IP 4000s NYC-F5-LTM-02: ~15,000–28,000 TPS) |
| **F5 BIG-IP active connections** | Sine-wave oscillation (LTM-01: ~40,000–80,000 · LTM-02: ~60,000–120,000 connections) |
| **F5 BIG-IP throughput** | Sine-wave oscillation in Kbps (LTM-01: ~800–1,600 Kbps · LTM-02: ~1,200–2,400 Kbps) |
| **F5 pool member curConns** | Sine-wave per pool member (0 for disabled/offline members) |
| **F5 TMM CPU** | Sine-wave oscillation per TMM (15–45%) |

---

## 📤 NetFlow v9 Details

### Switch NetFlow (template ID 256)
- **18 fields**: IN_BYTES, IN_PKTS, PROTOCOL, TOS, TCP_FLAGS, L4_SRC_PORT, IPV4_SRC_ADDR, SRC_MASK, INPUT_SNMP, L4_DST_PORT, IPV4_DST_ADDR, DST_MASK, OUTPUT_SNMP, IPV4_NEXT_HOP, SRC_AS, DST_AS, LAST_SWITCHED, FIRST_SWITCHED
- **Traffic patterns**: inter-VLAN routing, uplink trunk, management, spanning-tree BPDUs

### Firewall NetFlow (template ID 257)
- **19 fields**: all switch fields + `FW_EVENT (233)` — Cisco ASA firewall event field
- **FW_EVENT values**: `1` = flow created, `2` = flow deleted, `3` = flow denied
- **Traffic patterns**: outbound NAT, inbound web (permitted), inbound blocked, VPN ESP (proto 50), VPN IKE (UDP 500/4500), DMZ, management
- **Deny ratio**: ~33% of flows are denied (FW_EVENT=3)

### Router NetFlow (template ID 258)
- **20 fields**: all switch fields + OUT_BYTES + OUT_PKTS (bidirectional accounting)
- **Traffic patterns** (weighted):
  - LAN→WAN (30%): switch subnets → internet via WAN interface
  - WAN→LAN (20%): internet → switch subnets
  - Switch-to-switch routed (20%): inter-subnet flows via router
  - Inter-router (10%): NYC-WAN-RTR-01 ↔ NYC-WAN-RTR-02 P2P (10.1.0.0/30)
  - BGP (8%): TCP port 179 to ISP peers
  - OSPF (7%): protocol 89 to 224.0.0.5
  - Management (5%): SSH/SNMP to router mgmt IPs
  - MPLS transit (15%, NYC-WAN-RTR-02 only): MPLS-labeled transit flows

### Juniper Switch NetFlow (template ID 259)
- **17 fields**: IN_BYTES, IN_PKTS, PROTOCOL, TOS, TCP_FLAGS, L4_SRC_PORT, IPV4_SRC_ADDR, SRC_MASK, INPUT_SNMP, L4_DST_PORT, IPV4_DST_ADDR, DST_MASK, OUTPUT_SNMP, IPV4_NEXT_HOP, SRC_AS, DST_AS, LAST_SWITCHED
- **Traffic patterns**: access-to-server flows, inter-VLAN (IRB-routed), uplink-to-core, management (SSH/SNMP), DNS

### FortiGate NetFlow (template ID 260)
- **18 fields**: all switch fields + `FW_EVENT (233)` — FortiGate firewall event field (1 byte)
- **FW_EVENT values**: `1` = flow created, `2` = flow deleted, `3` = flow denied
- **Traffic patterns**: LAN→WAN (NAT), LAN→DMZ, WAN→DMZ (inbound), VPN tunnel (ESP proto 50), denied flows (~20%), management (SSH/SNMP), IKE (UDP 500)

### Palo Alto Networks NGFW NetFlow (template ID 270)
- **18 fields**: all switch fields + `FW_EVENT (233)` — PAN-OS firewall event field (1 byte)
- **FW_EVENT values**: `1` = flow created, `2` = flow deleted, `3` = flow denied
- **Traffic patterns** (weighted):
  - Trust→Untrust (30%): LAN users to internet via NAT policy
  - Trust→DMZ (15%): internal access to DMZ-hosted services
  - Untrust→DMZ (15%): inbound internet traffic to public-facing services
  - GlobalProtect VPN (15%): remote-user VPN flows — UDP/4501 (IPsec-ESP) and TCP/443 (SSL-VPN); GP pool `10.100.0.0/24`
  - Denied flows (10%): policy-blocked traffic with `FW_EVENT=3`
  - Management (5%): SSH/HTTPS/SNMP to MGMT interface
  - Threat scan (10%): simulated scan/exploit patterns (high port-count, SYN-only, etc.)
- **Env vars**: `NF9_SOURCE_ID` (default `48` for NGFW-01, `49` for NGFW-02), `FLOWS_PER_EXPORT=25`

### F5 BIG-IP LTM NetFlow (template IDs 257 + 258)
- **Two templates per export packet**: template 257 (client-side) + template 258 (server-side)
- **Template 257 — client-side**: external client → BIG-IP VIP; 18 fields: IN_BYTES, IN_PKTS, PROTOCOL, TOS, TCP_FLAGS, L4_SRC_PORT, IPV4_SRC_ADDR, SRC_MASK, INPUT_SNMP, L4_DST_PORT, IPV4_DST_ADDR, DST_MASK, OUTPUT_SNMP, IPV4_NEXT_HOP, SRC_AS, DST_AS, FIRST_SWITCHED, LAST_SWITCHED
- **Template 258 — server-side**: BIG-IP SNAT IP → pool member; same 18 fields — captures post-LTM translated flows
- **Traffic patterns** (weighted per 30-flow export):
  - Client-side flows (13/30): external clients → VIP addresses (`203.0.113.x`) — mix of HTTP/HTTPS/custom app ports
  - Server-side flows (12/30): SNAT IPs → pool member backends — matching client flows after LTM decision
  - Health monitor probes (3/30): BIG-IP self-IP → pool members (TCP SYN/ACK checks, ICMP echo)
  - Rejected / RST flows (2/30): connection refused or timeout — TCP RST, `forwarding_status=128`
- **Env vars**: `DEVICE_NAME`, `DEVICE_IP`, `SELF_EXT_IP`, `SNAT_POOL_PREFIX`, `POOL_MEMBER_PREFIX`, `FLOWS_PER_EXPORT`

---

## �� Syslog Details

### Switch Syslog (IOS — facility LOCAL7)
- Cisco IOS RFC 3164 format: `%FACILITY-SEVERITY-MNEMONIC: message`
- Message types: link up/down, STP topology changes, MAC learning, CDP discovery, interface errors, OSPF adjacency, authentication failures
- **Link-flap burst simulation**: periodic rapid up/down events on a random interface

### Firewall Syslog (ASA — facility LOCAL4)
- Cisco ASA format: `%ASA-SEVERITY-MSGID: message`
- **50+ message templates** covering connection tracking, ACL deny, NAT, VPN, threat detection, failover, authentication
- **Attack burst simulation** (4% probability per interval):
  - `port-scan`: 15 denied ports + scan alert
  - `brute-force-ssh`: 8 login failures + AAA failure
  - `syn-flood`: 10 duplicate SYN + rate exceeded
  - `reconnect-storm`: 6 build+teardown pairs

### Router Syslog (IOS-XE — facility LOCAL6)
- Cisco IOS-XE RFC 3164 format: `%FACILITY-SEVERITY-MNEMONIC: message`
- **35+ message templates** covering:
  - OSPF: `OSPF-5-ADJCHG` (full/loading/down), `OSPF-6-LSAUPD`, `OSPF-6-SUMMADD`
  - BGP: `BGP-5-ADJCHANGE` (up/down), `BGP-6-RT_DOWNLOAD`, `BGP-4-MAXPFX`
  - Interface: `LINEPROTO-5-UPDOWN`, `LINK-3-UPDOWN`, `IF-6-IFBWCHANGED`
  - Routing: `RT-6-ROUTEINSTALL`, `RT-4-ROUTEREMOVE`, `RT-6-BGPINSTALL`
  - CEF: `CEF-4-ADJCHANGE`, `CEF-6-TABLEINIT`
  - CDP: `CDP-5-NEIGHBOR` (switch↔router events), `CDP-4-NBRCHANGE`
  - MPLS (NYC-WAN-RTR-02 only): `LDP-5-NBRCHG`, `LDP-6-LBLBND`, `MPLS-6-XCON`
  - Management: `SSH-5-SSH2_SESSION`, `SYS-5-CONFIG_I`, `SEC_LOGIN-4-LOGIN_FAILED`
- **4 burst scenarios** (3% probability per interval):
  - `burst_ospf_flap`: full OSPF state machine (exstart→exchange→loading→full→down→full)
  - `burst_bgp_reset`: BGP peer down + prefix withdrawal + reconvergence
  - `burst_wan_flap`: carrier loss → BGP withdraw → route removal → recovery
  - `burst_switch_cdp_reconnect`: switch link down→up + CDP re-discovery + OSPF re-adjacency

### Juniper Switch Syslog (JUNOS format)
- JUNOS RFC 3164 format: `<PRI>MMM DD HH:MM:SS HOSTNAME DAEMON[PID]: message`
- **21 message templates** across JUNOS processes:
  - `rpd`: OSPF adjacency changes (`OSPF_NBR_STATE_CHANGE`), BGP session events (`BGP_PEER_STATE_CHANGE`)
  - `dcd`: interface up/down (`IFD_LINK_UP`, `IFD_LINK_DOWN`)
  - `lacpd`: LACP PDU events
  - `eswd`: STP topology changes (`STP_TOPOLOGY_CHANGE`)
  - `l2ald`: MAC learning / aging events
  - `mgd`: configuration commit (`UI_COMMIT`, `UI_COMMIT_COMPLETE`)
  - `sshd`: SSH authentication events
  - `chassisd`: fan/PSU/temperature alarms (`CHASSISD_FAN_SPEED_ABOVE_MAXIMUM`, `CHASSISD_PSU_FAILED`)
  - `snmpd`: SNMP request logging
  - `mib2d`: interface statistics refresh
  - `ntpd`: NTP synchronization
  - `kernel`: kernel logging events

### FortiGate Syslog (FortiOS key=value format)
- FortiOS key=value format: `<PRI>MMM DD HH:MM:SS HOSTNAME: date=... time=... devname=HOSTNAME devid=SERIAL logid=... type=... KEY=VALUE...`
- **14 log templates** covering:
  - `traffic`: allow/deny flows (srcip/dstip/dstport/proto/action/policyname/sentbyte/rcvdbyte)
  - `traffic wan-to-dmz`: inbound permitted flows
  - `event vpn`: VPN tunnel up/down (IKE/IPsec phase 1 & 2)
  - `event system user-login / user-fail`: admin authentication
  - `event system config-change`: configuration changes
  - `utm ips`: IPS detection/block events (attack name, severity)
  - `utm antivirus`: AV scan / virus detected
  - `utm webfilter`: web category filtering events
  - `event ha`: HA synchronization status
  - `event system cpu-spike`: high CPU notification
  - `event system ntp-sync`: NTP synchronization

### Palo Alto Networks NGFW Syslog (PAN-OS CSV format)
- PAN-OS CSV format: `<PRI>TIMESTAMP SERIAL LOGTYPE SUBTYPE ... field1,field2,...`  (comma-separated fields per log type)
- Facilities: `LOG_ALERT (14)` for TRAFFIC logs · `LOCAL0 (16)` for THREAT/SYSTEM logs · `LOCAL6 (22)` for CONFIG/GLOBALPROTECT logs
- **10 log generators** (weighted):
  - `TRAFFIC allow` (w=5): egress/ingress flows with bytes/packets, interface, policy name, NAT info
  - `TRAFFIC deny` (w=3): policy-blocked flows with rule name and action=deny
  - `THREAT vulnerability` (w=2): CVE-matched IPS events with severity, attacker/victim IP
  - `THREAT wildfire` (w=1): WildFire malware detection events with file hash, verdict
  - `THREAT url` (w=2): URL filtering events with category, action, user identity
  - `GLOBALPROTECT connect` (w=2): VPN user connect events with user@domain, source IP, GP gateway, tunnel type
  - `GLOBALPROTECT disconnect` (w=1): VPN user disconnect events with session duration
  - `SYSTEM ha` (w=1): HA state changes (active→passive, sync status, peer IP)
  - `SYSTEM config-commit` (w=1): configuration commit events with admin, serial, bytes written
  - `SYSTEM login` (w=1): admin login/logout events from management IP
- **GP users pool**: `user1@company.com` – `user49@company.com`
- **Admin accounts**: `admin`, `netops`, `secops`, `readonly`

### F5 BIG-IP LTM Syslog (RFC 3164 — facility LOCAL0)
- Format: `<PRI>MMM DD HH:MM:SS HOSTNAME tmm[PID]: message` — RFC 3164 with LOCAL0 facility (facility 16)
- **12 message templates** covering:
  - `tmm pool_member_down`: LTM pool member marked DOWN after monitor failure (member IP/port, pool name, monitor result)
  - `tmm pool_member_up`: LTM pool member returned to UP state after successful monitor check
  - `tmm connection_limit`: client connection rejected — virtual server connection limit reached
  - `tmm ssl_handshake_failure`: SSL/TLS handshake failure (client IP, cipher, alert code)
  - `tmm irule_event`: iRule log statement fired (virtual server, iRule name, event type, log message)
  - `tmm persist_record`: persistence table entry created/expired (client IP, persist value, virtual server)
  - `mcpd config_loaded`: configuration loaded/reloaded by mcpd daemon
  - `mcpd object_modified`: LTM object modified (pool, virtual server, node, monitor)
  - `sod failover_event`: failover state change (active → standby or standby → active) — sod daemon
  - `gtmd wideip_down`: GTM wide-IP marked down (all pool members offline)
  - `daemon ntp_sync`: NTP synchronization status (ntpd daemon)
  - `daemon snmpd_trap`: SNMP trap sent for threshold crossing (sysGlobalNewClientConnRate)
- **Facility**: `LOCAL0` (16) — standard F5 BIG-IP default for TMM/LTM events

---

## 🔧 Configuration

### `.env` — Collector Settings

```properties
# IP or hostname of your NetFlow + Syslog collector
COLLECTOR_HOST=192.168.1.100

# UDP port for NetFlow (standard: 2055)
NETFLOW_PORT=2055

# UDP port for Syslog (standard: 514)
SYSLOG_PORT=514
```

Compatible with: **ntopng**, **Graylog**, **Elasticsearch/Logstash**, **nfdump**, **Splunk**, **Zabbix**, **Prometheus** (via exporters), any RFC 3164 syslog receiver.

### Override at runtime
```bash
COLLECTOR_HOST=10.0.0.50 NETFLOW_PORT=2055 SYSLOG_PORT=514 ./manage.sh start
```

### SNMP Container Environment Variables

| Variable | Default | Description |
|---|---|---|
| `SNMP_PORT` | `161` | UDP port inside the container |
| `REGENERATE_DATA` | `false` | Set `true` to regenerate data on startup |
| `LOG_LEVEL` | `info` | snmpsim log level (debug/info/warning/error) |
| `DEVICE_PROFILE` | varies | Profile to load (`device1/2/3`, `firewall1/2`, `router1/2`, `juniper1/2`, `fortigate1/2`) |

### Regenerate SNMP Data
```bash
# Switches
python3 generate_snmprec.py --output-dir ./snmp_data
```

---

## 🧪 Test Commands

### SNMP — Switches
```bash
# Hostnames
snmpget -v2c -c public localhost:1161 1.3.6.1.2.1.1.5.0   # switch-1
snmpget -v2c -c public localhost:1162 1.3.6.1.2.1.1.5.0   # switch-2
snmpget -v2c -c public localhost:1163 1.3.6.1.2.1.1.5.0   # switch-3

# CPU (1-min average)
snmpget -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.109.1.1.1.1.3.1

# Memory used / free
snmpget -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.48.1.1.1.5.1
snmpget -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.48.1.1.1.6.1

# Interface HC counters (64-bit)
snmpwalk -v2c -c public localhost:1161 1.3.6.1.2.1.31.1.1.1.6

# Temperature sensors
snmpwalk -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.13.1.3.1

# VLANs
snmpwalk -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.46.1.3.1.1.3

# CDP Neighbors
snmpwalk -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.23.1.2.1.1

# PoE port power
snmpwalk -v2c -c public localhost:1161 1.3.6.1.4.1.9.9.402.1.2.1.6
```

### SNMP — Firewalls
```bash
# Hostnames
snmpget -v2c -c public localhost:1164 1.3.6.1.2.1.1.5.0   # firewall-1
snmpget -v2c -c public localhost:1165 1.3.6.1.2.1.1.5.0   # firewall-2

# Firewall connection counts
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.147

# VPN tunnel statistics
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.171

# NAT xlate count
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.266

# AnyConnect VPN sessions
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.392

# CPU & memory
snmpget -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.109.1.1.1.1.3.1
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.48

# ACL hit counters — CISCO-ACL-MIB (1.3.6.1.4.1.9.9.278)
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.1.1   # ACL names (caclCfgTable)
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.1.2   # ACE rules (caclCfgAceTable)
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.2     # hit counters (caclStatTable)
snmpwalk -v2c -c public localhost:1165 1.3.6.1.4.1.9.9.278.2     # FW2 hit counters

# Firewall Policy MIB — CISCO-FIREWALL-POLICY-MIB (1.3.6.1.4.1.9.9.491)
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.491.1.1   # policy table (cfwPolicyTable)
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.491.1.2   # class-map table
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.491.2     # policy statistics
```

### SNMP — Routers
```bash
# Hostnames
snmpget -v2c -c public localhost:1166 1.3.6.1.2.1.1.5.0   # router-1
snmpget -v2c -c public localhost:1167 1.3.6.1.2.1.1.5.0   # router-2

# OSPF adjacencies
snmpwalk -v2c -c public localhost:1166 1.3.6.1.2.1.14.10   # ospfNbrTable

# BGP peers
snmpwalk -v2c -c public localhost:1166 1.3.6.1.2.1.15.3    # bgpPeerTable

# MPLS LSP table (router-2 only)
snmpwalk -v2c -c public localhost:1167 1.3.6.1.2.1.10.166
```

### SNMP — Juniper Switches
```bash
# Hostnames
snmpget -v2c -c public localhost:1168 1.3.6.1.2.1.1.5.0   # juniper-switch-1 (NYC-JNX-SW-01)
snmpget -v2c -c public localhost:1169 1.3.6.1.2.1.1.5.0   # juniper-switch-2 (NYC-JNX-SW-02)

# Juniper chassis info
snmpget -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.1.2.0   # jnxBoxDescr
snmpget -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.1.3.0   # jnxBoxSerialNo

# Juniper RE0 CPU & memory (jnxOperatingTable)
snmpwalk -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.1.13.1.8    # jnxOperatingCPU
snmpwalk -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.1.13.1.11   # jnxOperatingBuffer

# Juniper fan RPM
snmpwalk -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.1.6.1       # jnxFanTable

# Juniper PSU state
snmpwalk -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.1.14.1      # jnxPowerSupplyTable

# Juniper DOM optical diagnostics (uplink xe-0/0/*)
snmpwalk -v2c -c public localhost:1168 1.3.6.1.4.1.2636.3.60           # JUNIPER-DOM-MIB

# LLDP neighbors
snmpwalk -v2c -c public localhost:1168 1.0.8802.1.1.2.1.4.1            # lldpRemTable

# Interface HC counters (64-bit)
snmpwalk -v2c -c public localhost:1168 1.3.6.1.2.1.31.1.1.1.6
```

### SNMP — FortiGate Firewalls
```bash
# Hostnames
snmpget -v2c -c public localhost:1170 1.3.6.1.2.1.1.5.0   # fortigate-1 (NYC-FGT-FW-01)
snmpget -v2c -c public localhost:1171 1.3.6.1.2.1.1.5.0   # fortigate-2 (NYC-FGT-FW-02)

# FortiGate system stats (CPU, memory, sessions)
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.4.1       # fgSys*
snmpget -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.4.1.3.0   # fgSysCpuUsage
snmpget -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.4.1.4.0   # fgSysMemUsage
snmpget -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.4.1.8.0   # fgSysSessionCount

# FortiGate VPN tunnels
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.12.2.2.1  # fgVpnTunEntTable

# FortiGate firewall policy hit counters
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.5.1.2.1   # fgFwPolTable

# FortiGate IPS / AV counters
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.9.2       # fgIps*
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.8.2       # fgAv*
```

### SNMP — Palo Alto Networks NGFWs
```bash
# Hostnames
snmpget -v2c -c public localhost:1172 1.3.6.1.2.1.1.5.0   # paloalto-1 (NYC-PA-FW-01)
snmpget -v2c -c public localhost:1173 1.3.6.1.2.1.1.5.0   # paloalto-2 (NYC-PA-FW-02)

# PAN-OS system stats (CPU mgmt/data plane, memory, disk, vsys count, HA state)
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1       # panSys*
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1.10.0  # panSysCpuUtilMgmt
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1.11.0  # panSysCpuUtilData
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1.12.0  # panSysMemUsage (KB)
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1.20.0  # panSysHAState

# PAN-OS session table (active sessions, utilization, throughput, GP users)
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.3       # panSession*
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.3.2.0   # panSessionActive
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.3.7.0   # panSessionUtilization
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.3.8.0   # panSessionThroughput (Kbps)

# GlobalProtect gateway stats
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.5       # panGlobalProtect*

# Virtual system resource counters
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.14      # panVsys*

# Threat / WildFire / URL counters
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.9       # panThreat*
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.9.1.0   # panThreatCount
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.9.4.0   # panWildfireSubmissions

# HA state
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.6       # panHA*
snmpget -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.6.2.0   # panHAState (1=active)

# Temperature sensors and fan speeds
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1.16   # panSysEnvironment
snmpwalk -v2c -c public localhost:1172 1.3.6.1.4.1.25461.2.1.2.1.17   # panSysFanSpeed

# FortiGate HA mode and stats
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.13        # fgHa*
snmpwalk -v2c -c public localhost:1171 1.3.6.1.4.1.12356.101.13        # NYC-FGT-FW-02 HA

# FortiGate log counters
snmpwalk -v2c -c public localhost:1170 1.3.6.1.4.1.12356.101.16.1      # fgLog*
```

### SNMP — F5 BIG-IP LTM
```bash
# Hostnames
snmpget -v2c -c public localhost:1174 1.3.6.1.2.1.1.5.0   # f5bigip-1 (NYC-F5-LTM-01)
snmpget -v2c -c public localhost:1175 1.3.6.1.2.1.1.5.0   # f5bigip-2 (NYC-F5-LTM-02)

# BIG-IP platform / version (sysProductVersion, sysProductBuild)
snmpget -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.4.2.0    # sysProductVersion
snmpget -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.4.3.0    # sysProductBuild
snmpget -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.1.1.1.26.0  # sysAttrFailoverStatus

# Global LTM stats (SSL TPS, connections, throughput)
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.2.1     # sysGlobalStats
snmpget -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.2.1.8.0  # sysStatClientCurConns
snmpget -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.2.1.9.0  # sysStatClientTotConns
snmpget -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.1.2.1.47.0 # sysStatSslTotCompatConns (SSL TPS)

# LTM Pool table (availability, LB method, member count)
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.5.1     # ltmPoolTable
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.5.6     # ltmPoolStatTable (curConns, bytes)
snmpwalk -v2c -c public localhost:1175 1.3.6.1.4.1.3375.2.2.5.1     # ltmPoolTable (NYC-F5-LTM-02)

# LTM Pool Member table (address, port, state, per-member stats)
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.5.3     # ltmPoolMemberTable
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.5.4     # ltmPoolMbrStatTable

# LTM Virtual Server table (VIP address, port, pool, state)
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.10.1    # ltmVirtualServTable
snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.10.2    # ltmVirtualServStatTable
snmpwalk -v2c -c public localhost:1175 1.3.6.1.4.1.3375.2.2.10.1    # ltmVirtualServTable (NYC-F5-LTM-02)
```
```bash
# Capture NetFlow datagrams
sudo tcpdump -i any -n udp port 2055 -X

# Capture Syslog messages
sudo tcpdump -i any -n udp port 514 -A

# Live container logs
docker logs -f netflow-firewall-1
docker logs -f syslog-firewall-1
docker logs -f netflow-switch-1
docker logs -f syslog-switch-1
```

---

## 🧪 Testing Firewall Logs

### Quick Test Script

A convenience script `scripts/test_firewall_logs.sh` is included to verify all firewall syslog and SNMP ACL data:

```bash
# Give execute permission (first time only)
chmod +x scripts/test_firewall_logs.sh

# Default — last 50 log lines per container + message statistics
bash scripts/test_firewall_logs.sh

# Real-time streaming (color-coded: green=permit, red=deny, yellow=attack)
bash scripts/test_firewall_logs.sh --live

# Filter by log type
bash scripts/test_firewall_logs.sh --permit    # 106015, 106100 permitted
bash scripts/test_firewall_logs.sh --deny      # 106001, 106006, 106014, 106021, 106023
bash scripts/test_firewall_logs.sh --acl       # all ACL-related message IDs
bash scripts/test_firewall_logs.sh --attack    # threat detection bursts (733100, 733101, 419002)
bash scripts/test_firewall_logs.sh --vpn       # VPN/IKE/IPSec events

# SNMP walk — ACL hit counters and policy stats
bash scripts/test_firewall_logs.sh --snmp

# Custom grep pattern
bash scripts/test_firewall_logs.sh --filter "OUTSIDE-IN"
bash scripts/test_firewall_logs.sh --filter "DMZ-IN"
bash scripts/test_firewall_logs.sh --filter "106023"
```

### Raw Docker Logs

```bash
# Stream live logs from both firewall syslog containers
docker logs -f syslog-firewall-1
docker logs -f syslog-firewall-2

# Strip the container prefix — show only the raw syslog message
docker logs syslog-firewall-1 2>&1 | grep "\[MSG\]" | sed 's/.*\[MSG\] //'

# Filter permit traffic only
docker logs syslog-firewall-1 2>&1 | grep -E "106015|106100.*permitted"

# Filter deny traffic only
docker logs syslog-firewall-1 2>&1 | grep -E "106001|106006|106014|106021|106023|106100.*denied"

# Filter by specific ACL
docker logs syslog-firewall-1 2>&1 | grep "OUTSIDE-IN"
docker logs syslog-firewall-1 2>&1 | grep "DMZ-IN"
docker logs syslog-firewall-2 2>&1 | grep "VOICE-DMZ-IN"

# Watch attack burst events
docker logs syslog-firewall-1 2>&1 | grep -E "733100|733101|419002|507003"
```

### Firewall ACL Log Message IDs Reference

| Message ID | Severity | Direction | Description |
|---|---|---|---|
| `%ASA-6-106015` | Info | Permit | Explicit ACE permit — `access-list OUTSIDE-IN permitted tcp …` |
| `%ASA-6-106100` | Info | Permit/Deny | Access-list hit — shows permit or deny with hit count |
| `%ASA-2-106023` | Error | Deny | Explicit ACE deny — `access-list OUTSIDE-IN denied tcp …` |
| `%ASA-2-106001` | Error | Deny | Implicit TCP deny — inbound TCP without an explicit permit |
| `%ASA-6-106006` | Info | Deny | Implicit UDP deny — inbound UDP without an explicit permit |
| `%ASA-2-106014` | Error | Deny | ICMP deny — inbound ICMP to host unreachable |
| `%ASA-4-106021` | Warning | Deny | uRPF / RFC 1918 deny — spoofed source address dropped |

### Simulated ACL Rules

| ACL Name | Interface | Rules | Description |
|---|---|---|---|
| `OUTSIDE-IN` | outside → inside | 15 rules | Inbound internet traffic: permit HTTPS/HTTP/IKE/ESP, deny RFC1918/threats |
| `INSIDE-OUT` | inside → outside | 4 rules | Outbound LAN traffic: permit web/DNS, deny everything else |
| `DMZ-IN` | dmz → inside | 5 rules | DMZ-originated traffic: permit DB/LDAP/Syslog, deny all |
| `VOICE-DMZ-IN` | voice-dmz → inside | 3 rules | Voice zone: permit SIP/RTP, deny all (NYC-ASA-FW-02 only) |

### SNMP ACL MIB Verification

```bash
# Walk ACL names — should return OUTSIDE-IN, INSIDE-OUT, DMZ-IN (+ VOICE-DMZ-IN on FW2)
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.1.1.1.1
snmpwalk -v2c -c public localhost:1165 1.3.6.1.4.1.9.9.278.1.1.1.1

# Walk ACE rules — returns protocol, src, dst, port per ACL entry
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.1.2.1.1

# Walk permit/deny hit counters — live-incrementing
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.2.1.1.3   # permit hits
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.278.2.1.1.4   # deny hits

# Walk firewall policy stats — match/drop counters per class-map
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.491.1.1.1.1   # policy names
snmpwalk -v2c -c public localhost:1164 1.3.6.1.4.1.9.9.491.2.2.1.1   # policy drop stats
```

### UDP Syslog Listener (receive directly on host)

> **Prerequisites**: Update `.env` to point syslog containers at your host IP.

```bash
# Find your host IP (WSL2 / Linux)
ip route | awk '/default/ {print $3}'
hostname -I | awk '{print $1}'

# Update .env
COLLECTOR_HOST=<your-host-ip>   # e.g. 172.18.30.32
SYSLOG_PORT=514

# Restart syslog containers to pick up new target
docker compose up -d syslog-firewall-1 syslog-firewall-2

# Listen for incoming syslog UDP on port 514
nc -luk 514

# Or capture with tcpdump and decode ASCII
sudo tcpdump -i any -n udp port 514 -A

# Or save to file for analysis
nc -luk 514 | tee firewall-syslog.log
```

---

## 📋 Requirements

- **Docker** ≥ 20.x
- **Docker Compose** ≥ 2.x
- **Python 3.8+** (for local data generation only)
- `net-snmp-utils` / `snmp-utils` — for `snmpget`/`snmpwalk` test commands
- `tcpdump` — for NetFlow/Syslog capture tests

---

## � Security — Dependency Updates

### CVE Remediation (applied)

| CVE | Severity | CVSS | Affected Package | Fix |
|---|---|---|---|---|
| CVE-2025-56005 | **Critical** | 9.8 | `ply==3.11` (transitive via `pysmi==0.3.4`) | Upgraded `pysmi` → `1.6.3` (drops `ply` entirely) |
| CVE-2026-23490 | **High** | 7.5 | `pyasn1==0.4.8` (direct) | Upgraded `pyasn1` → `0.6.2` |

### Dependency versions (all three `requirements.txt` files — switch, firewall, router)

| Package | Old version | New version | Notes |
|---|---|---|---|
| `snmpsim` | `0.4.7` | `1.2.1` | Lextudio maintained fork |
| `pysnmp` | `4.4.12` | `7.1.22` | Required by snmpsim 1.x |
| `pyasn1` | `0.4.8` | `0.6.2` | **Fixes CVE-2026-23490** |
| `pysmi` | `0.3.4` | `1.6.3` | **Fixes CVE-2025-56005** (removes `ply` transitive dep) |

### Breaking change in snmpsim 1.0.0

The CLI entrypoint was renamed: `snmpsimd.py` → `snmpsim-command-responder`.
All three `entrypoint.sh` files have been updated accordingly.

### Rebuild after update

```bash
docker compose build --no-cache
docker compose up -d
docker compose ps   # verify all containers are healthy
```

---

## �📝 Technical Notes

- `.snmprec` files use snmpsim format: `OID|type_code|value` or `OID|type_code:numeric|params`
- **Dynamic metrics** use the snmpsim `numeric` variation module — formula: `result = f(t*rate)*scale + offset + initial`; counters use `cumulative=1`; gauges use `function=sin`
- Data is **deterministically random** (seeded per device name) — values are consistent across regenerations
- Each SNMP container copies its `.snmprec` file to `public.snmprec` on startup (SNMP community = `public`)
- To expose on standard port 161: change `1161:161/udp` → `161:161/udp` (requires root/CAP_NET_BIND_SERVICE)
- On Linux, `host.docker.internal` does **not** resolve automatically — set a real IP in `.env`
- **NetFlow template IDs**: `256` (switches) · `257` (ASA firewalls + FW_EVENT / F5 BIG-IP client-side) · `258` (routers + OUT_BYTES/OUT_PKTS / F5 BIG-IP server-side) · `259` (Juniper switches) · `260` (FortiGate + FW_EVENT field 233) · `270` (Palo Alto NGFW + FW_EVENT field 233)
- **Syslog facilities**: `LOCAL7` = IOS switches · `LOCAL4` = ASA firewalls · `LOCAL6` = IOS-XE routers · JUNOS format = Juniper EX4300 · FortiOS key=value = FortiGate · PAN-OS CSV = Palo Alto NGFW · `LOCAL0` = F5 BIG-IP LTM (TMM/LTM events)
- **Router CDP data** encodes live switch↔router topology — NYC-CORE-SW-01 / NYC-DIST-SW-01 appear as CDP neighbors on NYC-WAN-RTR-01 and NYC-WAN-RTR-02 respectively
- **MPLS** is enabled only on NYC-WAN-RTR-02 (ISR4331) — MPLS-LSR-MIB OIDs and MPLS syslog/NetFlow flows are generated only for that device
- **Juniper LLDP topology**: NYC-JNX-SW-01 reports NYC-CORE-SW-01 as its upstream LLDP neighbor; NYC-JNX-SW-02 reports NYC-DIST-SW-01
- **FortiGate HA**: NYC-FGT-FW-01 (`fortigate-1`) runs as standalone; NYC-FGT-FW-02 (`fortigate-2`) runs as HA Active-Passive backup with an additional HA heartbeat interface
- **FortiGate FW_EVENT**: NetFlow field 233 (1 byte) is set to `1` (created), `2` (deleted), or `3` (denied) — compatible with FortiAnalyzer and ntopng FortiGate templates
- **Palo Alto HA**: NYC-PA-FW-01 (`paloalto-1`) is HA active (PA-3220); NYC-PA-FW-02 (`paloalto-2`) is HA passive (PA-3260) — `panHAState` OID reflects 1=active / 2=passive
- **Palo Alto GlobalProtect**: `panGlobalProtect` table simulates 2 GP gateways on NGFW-01 with oscillating connected user counts; NGFW-02 has 1 backup gateway
- **Palo Alto FW_EVENT**: NetFlow template ID 270 includes GlobalProtect-specific flows (UDP/4501 IPsec, TCP/443 SSL fallback) and field 233 (FW_EVENT: 1=created, 2=deleted, 3=denied)
- **PAN-OS syslog format**: TRAFFIC / THREAT / GLOBALPROTECT / CONFIG / SYSTEM log types in comma-separated PAN-OS format — compatible with Splunk `pan` add-on and Elastic `panw` integration
- **F5 BIG-IP HA state**: both `f5bigip-1` and `f5bigip-2` report `sysAttrFailoverStatus = 1` (active/standalone) — simulating independent BIG-IP appliances; no HA pair state is simulated
- **F5 OID index encoding**: pool/member/virtual-server names use F5's ASCII length-prefixed dotted-decimal index encoding — e.g. pool name `pool_http_prod` → `14.112.111.111.108.95.104.116.116.112.95.112.114.111.100` in the OID path
- **F5 SNAT pool**: NetFlow server-side flows (template 258) use a SNAT IP prefix distinct from the VIP addresses — ensures collectors can distinguish client-facing vs server-facing flow records
- **F5 BIG-IP syslog facility**: `LOCAL0` (facility code 16) — this is the F5 default facility for TMM and LTM system events; health monitor and iRule logs also use this facility
