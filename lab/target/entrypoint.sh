#!/bin/bash
# ============================================================
# Target Container Entrypoint
# Starts all intentionally vulnerable services.
# ============================================================

set -e

# Start SSH
service ssh start
echo "[target] sshd started"

# Start Apache
service apache2 start
echo "[target] apache2 started"

# Start vsftpd 2.3.4 (backdoored)
/usr/local/sbin/vsftpd /etc/vsftpd.conf &
echo "[target] vsftpd 2.3.4 (backdoored) started"

# Start Filebeat (ships logs to Elasticsearch)
# Retry until SIEM is ready — ELK can take 60-90s to initialize.
echo "[target] waiting for Elasticsearch at $ELASTIC_URL ..."
until curl -s -u "elastic:${ELASTIC_PASSWORD}" "${ELASTIC_URL}/_cluster/health" | grep -q '"status"'; do
    sleep 5
done
filebeat -e &
echo "[target] filebeat started, shipping logs to $ELASTIC_URL"

echo "[target] all services running. Container is ready."
exec tail -f /dev/null
