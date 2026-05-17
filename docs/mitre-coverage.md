# MITRE ATT&CK Coverage

All 9 attack techniques exercised in this simulation, mapped to ATT&CK.

| Technique ID | Name | Tactic | Phase | Sigma Rule | Splunk SPL |
|-------------|------|--------|-------|-----------|-----------|
| T1595 | Active Scanning | Reconnaissance | Recon | T1046_network_scan.yml | ✅ |
| T1046 | Network Service Discovery | Discovery | Recon | T1046_network_scan.yml | ✅ |
| T1592.002 | Gather Victim Software Info | Reconnaissance | Recon | — | — |
| T1190 | Exploit Public-Facing Application | Initial Access | Exploit | T1190_vsftpd_exploit.yml | ✅ |
| T1059.004 | Unix Shell | Execution | Exploit | T1059_shell_exec.yml | ✅ |
| T1548.001 | Setuid and Setgid | Privilege Escalation | Post-Exploit | T1548_suid_abuse.yml | ✅ |
| T1552.001 | Credentials In Files | Credential Access | Post-Exploit | — | — |
| T1021.004 | Remote Services: SSH | Lateral Movement | Post-Exploit | T1078_cred_reuse.yml | ✅ |
| T1053.003 | Scheduled Task: Cron | Persistence | Post-Exploit | T1053_cron_add.yml | ✅ |
| T1098.004 | SSH Authorized Keys | Persistence | Post-Exploit | T1021_ssh_new_key.yml | ✅ |
| T1048.003 | Exfiltration Over DNS | Exfiltration | Exfil | T1048_dns_exfil.yml | ✅ |
| T1041 | Exfiltration Over C2 | Exfiltration | Exfil | T1041_http_exfil.yml | ✅ |

## Detection Coverage: 9 of 12 techniques have Sigma rules (75%)

The 3 techniques without dedicated rules (T1592.002, T1552.001) are detected
indirectly: T1592.002 is covered by the Nmap scan rule, and T1552.001 is
visible in auth.log as a file read event.
