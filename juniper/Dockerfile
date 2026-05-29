FROM python:3.11-slim

LABEL maintainer="network-devices-simulator"
LABEL description="Juniper EX4300 Switch SNMP Simulator"

RUN apt-get update && apt-get install -y \
        gcc libffi-dev libssl-dev net-tools iputils-ping curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r snmpsim && useradd -r -g snmpsim snmpsim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY entrypoint.sh /entrypoint.sh
COPY generate_juniper_snmprec.py /app/generate_juniper_snmprec.py

RUN chmod +x /entrypoint.sh \
    && mkdir -p /usr/local/share/snmpsim/data /tmp/snmpsim-cache \
    && chown -R snmpsim:snmpsim /usr/local/share/snmpsim /tmp/snmpsim-cache /app

# Run generator at build time so the image ships with pre-built data
RUN cd /app && python generate_juniper_snmprec.py --output-dir /usr/local/share/snmpsim/data \
    && chown -R snmpsim:snmpsim /usr/local/share/snmpsim

USER snmpsim
EXPOSE 161/udp

ENTRYPOINT ["/entrypoint.sh"]
