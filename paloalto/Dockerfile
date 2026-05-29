FROM python:3.11-slim

LABEL maintainer="netops@company.com"
LABEL description="Palo Alto Networks NGFW SNMP Simulator (snmpsim)"

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -r -s /bin/false snmpsim

# Install Python dependencies
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy SNMP data generator and entry point
COPY generate_paloalto_snmprec.py .
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Pre-generate SNMP data at build time (baked into the image layer)
RUN python generate_paloalto_snmprec.py --output-dir /usr/local/share/snmpsim/data \
    && chown -R snmpsim:snmpsim /usr/local/share/snmpsim

USER snmpsim

EXPOSE 161/udp

ENTRYPOINT ["/entrypoint.sh"]
