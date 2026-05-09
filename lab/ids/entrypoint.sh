#!/bin/bash
# ============================================================
# IDS Container Entrypoint
# Detects the attack_net interface and starts Suricata + Zeek.
# ============================================================

set -e

# The interface name inside the container depends on Docker's network driver.
# We detect it by finding the interface on the 172.20.0.0/24 subnet.
IDS_IFACE=$(ip route | grep '172.20.0' | awk '{print $3}' | head -1)
IDS_IFACE="${IDS_IFACE:-eth0}"
echo "[ids] monitoring interface: $IDS_IFACE"

# Start Suricata in IDS mode (no packet dropping — observe only).
# -i: interface, -D: daemonize, --af-packet: high-performance capture.
suricata -c /etc/suricata/suricata.yaml -i "$IDS_IFACE" -D \
    -l /var/log/ids/suricata/ \
    --af-packet
echo "[ids] suricata started"

# Start Zeek on the same interface.
zeek -i "$IDS_IFACE" /usr/share/zeek/site/local.zeek \
    Log::default_logdir=/var/log/ids/zeek/ &
echo "[ids] zeek started"

# Wait for SIEM and start Filebeat
echo "[ids] waiting for Elasticsearch at $ELASTIC_URL ..."
until curl -s -u "elastic:${ELASTIC_PASSWORD}" "${ELASTIC_URL}/_cluster/health" | grep -q '"status"'; do
    sleep 5
done
filebeat -e &
echo "[ids] filebeat started"

exec tail -f /dev/null
