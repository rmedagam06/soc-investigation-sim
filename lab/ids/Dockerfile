# ============================================================
# IDS Container — Suricata + Zeek
#
# Role: Passive traffic analysis on attack_net.
#
# Suricata:
#   - Network IDS/IPS engine with rule-based detection.
#   - Runs in IDS mode (AF_PACKET) on the attack_net interface.
#   - Outputs alerts as EVE JSON → /var/log/ids/suricata/eve.json
#   - Uses ET Open ruleset (free Emerging Threats) + custom rules.
#
# Zeek (formerly Bro):
#   - Network security monitoring framework.
#   - Produces structured logs: conn.log, dns.log, http.log,
#     ftp.log, files.log, weird.log.
#   - Outputs to /var/log/ids/zeek/
#
# Filebeat ships both log directories to Elasticsearch.
# ============================================================

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    suricata \
    zeek \
    curl \
    python3 \
    python3-pip \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Download Emerging Threats Open ruleset for Suricata.
# ET Open is community-maintained and covers most known attack signatures.
RUN mkdir -p /var/lib/suricata/rules && \
    curl -sL https://rules.emergingthreats.net/open/suricata-6.0/emerging.rules.tar.gz \
    -o /tmp/et-rules.tar.gz && \
    tar xzf /tmp/et-rules.tar.gz -C /var/lib/suricata/rules && \
    rm /tmp/et-rules.tar.gz

# Install Filebeat to ship IDS logs to the SIEM
RUN curl -sL https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.13.0-amd64.deb \
    -o /tmp/filebeat.deb \
    && dpkg -i /tmp/filebeat.deb \
    && rm /tmp/filebeat.deb

# Suricata configuration (written by entrypoint based on detected interface)
COPY suricata.yaml /etc/suricata/suricata.yaml

# Zeek local site configuration — loads custom scripts
COPY zeek-local.zeek /usr/share/zeek/site/local.zeek

# Filebeat config for IDS log shipping
COPY filebeat-ids.yml /etc/filebeat/filebeat.yml

# Create log directories
RUN mkdir -p /var/log/ids/suricata /var/log/ids/zeek

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
