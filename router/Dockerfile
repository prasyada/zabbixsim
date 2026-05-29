FROM python:3.11-slim

LABEL maintainer="network-devices-simulator"
LABEL description="Cisco Router SNMP Simulator (ISR4451-X / ISR4331)"

RUN apt-get update && apt-get install -y \
        gcc libffi-dev libssl-dev net-tools iputils-ping curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r snmpsim && useradd -r -g snmpsim snmpsim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY entrypoint.sh /entrypoint.sh
COPY generate_router_snmprec.py /app/generate_router_snmprec.py

RUN chmod +x /entrypoint.sh \
    && mkdir -p /usr/local/share/snmpsim/data /tmp/snmpsim-cache \
    && chown -R snmpsim:snmpsim /usr/local/share/snmpsim /tmp/snmpsim-cache /app

USER snmpsim
EXPOSE 161/udp

ENTRYPOINT ["/entrypoint.sh"]
