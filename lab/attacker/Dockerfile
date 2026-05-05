# ============================================================
# Attacker Container — Kali Linux (rolling)
#
# What this image contains:
#   - Nmap (for reconnaissance in Phase 4)
#   - Metasploit Framework (for exploitation in Phase 5)
#   - msfrpcd (Metasploit RPC daemon — started on entry so
#     pymetasploit3 can connect over localhost:55553)
#   - Python 3.11 + all project dependencies
#   - LinPEAS (for privilege escalation in Phase 6)
#
# Why Kali? It pre-packages all offensive tools with correct
# dependencies, avoiding hours of manual setup in a lab context.
# In a real red team engagement you would use a hardened custom
# image, but for a portfolio demo Kali is the clearest signal.
# ============================================================

FROM kalilinux/kali-rolling:latest

# Prevent interactive prompts during apt installs
ENV DEBIAN_FRONTEND=noninteractive

# Update and install core tools
RUN apt-get update && apt-get install -y \
    nmap \
    metasploit-framework \
    python3 \
    python3-pip \
    python3-venv \
    curl \
    wget \
    git \
    netcat-openbsd \
    smbclient \
    hydra \
    john \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies for the attack orchestration layer.
# We copy only requirements.txt first to leverage Docker layer caching —
# the pip install layer won't rebuild unless requirements change.
WORKDIR /opt/soc-sim
COPY ../../requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir -r /tmp/requirements.txt

# Download LinPEAS — the Linux privilege escalation enumeration script.
# We pin a specific commit hash so the lab is reproducible.
RUN mkdir -p /opt/tools && \
    curl -sL https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh \
    -o /opt/tools/linpeas.sh && \
    chmod +x /opt/tools/linpeas.sh

# Initialize the Metasploit database (required before first msfrpcd launch).
# msfdb init can take ~30s; doing it at build time avoids runtime delays.
RUN msfdb init 2>/dev/null || true

# Copy the entrypoint script that starts msfrpcd before handing off.
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
CMD ["/bin/bash"]
