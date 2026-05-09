# ============================================================
# Zeek Local Site Configuration
#
# Zeek (formerly Bro) is a network security monitoring framework.
# Unlike Suricata which is rule/signature-based, Zeek produces
# structured semantic logs — it tells you WHAT happened, not just
# whether a signature matched.
#
# Key logs produced:
#   conn.log  — every TCP/UDP connection: src, dst, port, bytes, duration
#   dns.log   — every DNS query/answer (critical for exfil detection)
#   http.log  — HTTP request URIs, methods, response codes, user-agents
#   ftp.log   — FTP commands, file transfers
#   files.log — file extraction metadata
#   weird.log — protocol anomalies (important for detecting novel attacks)
#   notice.log — Zeek's own alert output
# ============================================================

# Load standard Zeek policy scripts
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/ftp
@load base/protocols/http
@load base/protocols/ssh
@load base/protocols/ssl
@load base/files/hash        # SHA-256 hash all extracted files
@load base/files/extract     # Extract transferred files for forensics

# Policy additions
@load policy/protocols/conn/vlan-logging
@load policy/protocols/conn/mac-logging
@load policy/misc/scan        # Detect port scans → writes to notice.log
@load policy/misc/detect-traceroute

# Custom scripts for this lab (written in Phase 8)
@load custom/detect_vsftpd_backdoor
@load custom/detect_dns_exfil

# Log all DNS queries — critical for Phase 6 DNS exfiltration detection
redef DNS::max_pending_msgs = 10000;

# Generate notices for port scans from external hosts
redef Scan::scan_threshold = 15;
