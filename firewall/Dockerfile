FROM python:3.11-slim

LABEL maintainer="network-devices-simulator"
LABEL description="Cisco ASA Firewall SNMP Simulator"

# System deps
RUN apt-get update && apt-get install -y \
        gcc libffi-dev libssl-dev net-tools iputils-ping curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r snmpsim && useradd -r -g snmpsim snmpsim

WORKDIR /app

# Python deps (same versions as switch simulator)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App files
COPY entrypoint.sh /entrypoint.sh
COPY generate_firewall_snmprec.py /app/generate_firewall_snmprec.py

RUN chmod +x /entrypoint.sh \
    && mkdir -p /usr/local/share/snmpsim/data /tmp/snmpsim-cache \
    && chown -R snmpsim:snmpsim /usr/local/share/snmpsim /tmp/snmpsim-cache /app

USER snmpsim
EXPOSE 161/udp

ENTRYPOINT ["/entrypoint.sh"]
