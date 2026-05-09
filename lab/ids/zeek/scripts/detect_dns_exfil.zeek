# ============================================================
# Zeek Custom Script: DNS Exfiltration Detection
#
# Detects DNS-based data exfiltration (T1048.003) by:
# 1. Flagging DNS query labels longer than 50 characters
#    (base64-encoded data chunks are always long)
# 2. Counting query volume to a single resolver (high volume = tunneling)
#
# This fires during the exfiltration.py DNS tunneling phase.
# The notice appears in Zeek's notice.log, which Filebeat ships to ELK.
# ============================================================

@load base/protocols/dns

module DNSExfil;

export {
    redef enum Notice::Type += {
        Long_DNS_Query,        ## Suspiciously long DNS query label
        High_Volume_DNS        ## High-volume DNS to single resolver
    };

    ## Labels longer than this are suspicious (base64 chunks)
    const max_label_length = 50 &redef;

    ## More than this many queries to one resolver in tracking_window = alert
    const volume_threshold = 30 &redef;
    const tracking_window = 60sec &redef;
}

# Per-resolver query counter with expiration
global resolver_counts: table[addr] of count &default=0 &create_expire=tracking_window;

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    # Check for long labels (DNS tunneling)
    if ( |query| > max_label_length )
        {
        NOTICE([$note=Long_DNS_Query,
                $conn=c,
                $msg=fmt("Long DNS query (%d chars) from %s: %s...",
                         |query|, c$id$orig_h, sub_bytes(query, 0, 40)),
                $identifier=cat(c$id$orig_h, sub_bytes(query, 0, 20)),
                $suppress_for=5min]);
        }

    # Count queries per resolver
    local resolver = c$id$resp_h;
    resolver_counts[resolver] += 1;

    if ( resolver_counts[resolver] == volume_threshold )
        {
        NOTICE([$note=High_Volume_DNS,
                $conn=c,
                $msg=fmt("High-volume DNS: %s sent %d queries to resolver %s in %s",
                         c$id$orig_h, volume_threshold, resolver, tracking_window),
                $identifier=cat(c$id$orig_h, resolver),
                $suppress_for=10min]);
        }
    }
