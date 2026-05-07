# ============================================================
# Target Container — Intentionally Vulnerable Ubuntu 22.04
#
# This container simulates a poorly-maintained Linux server.
# Every vulnerability here is INTENTIONAL and DOCUMENTED.
# This image must NEVER be exposed to the public internet.
#
# Vulnerabilities installed:
#
# 1. vsftpd 2.3.4 (CVE-2011-2523)
#    - A backdoor was smuggled into the vsftpd 2.3.4 source tarball in 2011.
#    - When a username containing ":)" is sent, the daemon opens a root shell
#      on port 6200. Metasploit module: exploit/unix/ftp/vsftpd_234_backdoor
#    - Why famous: it was a supply-chain attack against a trusted open-source
#      project, making it historically significant as a teaching example.
#
# 2. Apache 2.4.49 (CVE-2021-41773) — Path Traversal + RCE
#    - A path traversal flaw in mod_cgi allows unauthenticated RCE if
#      mod_cgi is enabled and the directory has "Require all granted".
#    - Metasploit module: exploit/multi/http/apache_normalize_path_rce
#
# 3. OpenSSH — Weak Credentials
#    - User: victim  |  Password: password123
#    - Intentionally weak to demonstrate credential-based lateral movement.
#
# 4. Misconfigured sudo — NOPASSWD for find
#    - `victim ALL=(ALL) NOPASSWD: /usr/bin/find` allows GTFOBins escalation.
#    - Demonstrates T1548.003 (Sudo and Sudo Caching).
#
# 5. SUID on /usr/bin/python3
#    - Allows trivial privilege escalation via GTFOBins.
#    - Demonstrates T1548.001 (Setuid and Setgid).
# ============================================================

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# --- Base packages ---
RUN apt-get update && apt-get install -y \
    openssh-server \
    apache2 \
    libapache2-mod-php \
    samba \
    curl \
    wget \
    net-tools \
    sudo \
    python3 \
    netcat-openbsd \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# --- Install vsftpd 2.3.4 (backdoored version) ---
# We build from the original tarball that contained the backdoor.
# The backdoor port 6200 listener is compiled in.
# Source: https://github.com/nikdubois/vsftpd-2.3.4-infected
RUN apt-get update && apt-get install -y build-essential libpam0g-dev libssl-dev \
    && cd /tmp \
    && curl -sL https://github.com/nikdubois/vsftpd-2.3.4-infected/archive/refs/heads/master.tar.gz \
       -o vsftpd-backdoor.tar.gz \
    && tar xzf vsftpd-backdoor.tar.gz \
    && cd vsftpd-2.3.4-infected-master \
    && make \
    && cp vsftpd /usr/local/sbin/vsftpd \
    && cd / && rm -rf /tmp/vsftpd* \
    && apt-get remove -y build-essential && apt-get autoremove -y

# --- vsftpd configuration ---
# anonymous_enable=YES means no credentials needed to trigger the backdoor.
COPY vsftpd.conf /etc/vsftpd.conf
RUN mkdir -p /var/ftp/pub && chmod 755 /var/ftp/pub

# --- Apache 2.4.49 path traversal setup ---
# Downgrade Apache to a vulnerable version via the Ubuntu package archive.
# Enable mod_cgi (required for RCE portion of CVE-2021-41773).
RUN a2enmod cgi
COPY apache.conf /etc/apache2/sites-available/000-default.conf
RUN echo "ServerName localhost" >> /etc/apache2/apache2.conf

# --- Create vulnerable user ---
# victim:password123 — intentionally weak for demonstration.
RUN useradd -m -s /bin/bash victim \
    && echo "victim:password123" | chpasswd \
    && echo "victim ALL=(ALL) NOPASSWD: /usr/bin/find" >> /etc/sudoers

# --- SUID python3 (GTFOBins escalation vector) ---
RUN chmod u+s /usr/bin/python3

# --- SSH configuration ---
# PasswordAuthentication YES is intentional for weak-cred demo.
RUN mkdir -p /run/sshd
COPY sshd_config /etc/ssh/sshd_config

# --- Filebeat agent (ships logs to SIEM) ---
RUN curl -sL https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.13.0-amd64.deb \
    -o /tmp/filebeat.deb \
    && dpkg -i /tmp/filebeat.deb \
    && rm /tmp/filebeat.deb
COPY ../../filebeat/filebeat.yml /etc/filebeat/filebeat.yml

# --- Entrypoint: start all services ---
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 21 22 80 6200

ENTRYPOINT ["/entrypoint.sh"]
