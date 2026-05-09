# ============================================================
# Zeek Custom Script: vsftpd 2.3.4 Backdoor Detection
#
# Detects CVE-2011-2523: any TCP connection to or from port 6200
# is definitively the vsftpd backdoor shell. Port 6200 has no
# legitimate standard service assignment.
#
# Why Zeek instead of just Suricata?
# Zeek gives us semantic context: we can correlate the port 6200
# connection with the preceding FTP session from the same source IP,
# making the detection story richer and harder to dispute.
# ============================================================

@load base/protocols/conn

module VsftpdBackdoor;

export {
    redef enum Notice::Type += {
        Backdoor_Port_6200   ## vsftpd 2.3.4 backdoor shell detected
    };
}

event connection_established(c: connection)
    {
    if ( c$id$resp_p == 6200/tcp || c$id$orig_p == 6200/tcp )
        {
        NOTICE([$note=Backdoor_Port_6200,
                $conn=c,
                $msg=fmt("vsftpd 2.3.4 backdoor shell detected: %s -> %s:%d (CVE-2011-2523)",
                         c$id$orig_h, c$id$resp_h, c$id$resp_p),
                $identifier=cat(c$id$orig_h, c$id$resp_h),
                $suppress_for=10min]);
        }
    }
