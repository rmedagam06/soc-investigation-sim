#!/bin/bash
# ============================================================
# Attacker Container Entrypoint
#
# Starts the Metasploit RPC daemon (msfrpcd) in the background
# before handing control to the CMD (bash or a Python script).
#
# msfrpcd is what pymetasploit3 connects to — it exposes the
# full Metasploit API over an authenticated HTTP/SSL socket on
# port 55553. Without this, attack/02_exploitation/msf_client.py
# would have nothing to talk to.
# ============================================================

set -e

MSF_RPC_PASS="${MSF_RPC_PASS:-changeme_msf}"

echo "[*] Starting Metasploit RPC daemon (msfrpcd) on port 55553..."
msfrpcd -P "${MSF_RPC_PASS}" -S -f -a 127.0.0.1 &

# Give msfrpcd a moment to initialize before Python scripts try to connect.
# We poll the port rather than sleeping blind.
echo "[*] Waiting for msfrpcd to be ready..."
for i in $(seq 1 30); do
    nc -z 127.0.0.1 55553 2>/dev/null && echo "[+] msfrpcd is ready." && break
    sleep 1
done

echo "[*] Lab attacker container is ready."
exec "$@"
