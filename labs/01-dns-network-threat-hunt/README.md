# Incident Report 01: Network Reconnaissance, NBNS Spoofing & DNS Beaconing

## 1. Summary of Alert
* **Date of Analysis:** November 13, 2026
* **Severity:** High
* **MITRE ATT&CK Mapping:** T1046 (Network Service Discovery), T1557.001 (LLMNR/NBT-NS Poisoning), T1071.004 (Application Layer Protocol: DNS)
* **Overview:** Analysis of network and DNS telemetry revealed three distinct suspicious behaviors: automated reverse DNS scanning, high-volume NetBIOS/WPAD broadcast queries vulnerable to credential relay, and anomalous TXT record beaconing.

---

## 2. Investigation Steps & Findings

### Finding A: Automated Scanning / Reverse DNS Enumeration
* **Source Host:** `192.168.202.83`
* **Evidence:** Host generated **4,175 NXDOMAIN** and **3,073** responses querying `44.206.x.x.in-addr.arpa` (PTR records).
* **Analysis:** Indicates an attacker or rogue script running active network sweeps (e.g., `nmap -sL` reconnaissance) across the subnet to map active hostnames.

### Finding B: WPAD & NetBIOS Broadcast Spoofing Risk
* **Source Host:** `192.168.202.76` (and related internal hosts)
* **Evidence:** Sent **6,929 NBNS queries** for `HPE8AA67...`.
* **Analysis:** Excessive NetBIOS Name Service broadcasts expose the local segment to Responder/spoofing attacks, allowing an attacker to poison replies and capture NTLMv2 password hashes.

### Finding C: Unusual High-Frequency TXT Beaconing & Tunneling
* **Source Hosts:** `192.168.202.93` & `10.x.17.210`
* **Evidence:** 
  * Host `.93` made **6,038** anomalous queries to `apple.com` (outside standard UDP port 123 NTP behavior).
  * Detected **27,425** queries linked to IPv6 tunneling over IPv4 (`teredo` / `isatap` style traffic) and **10,685** burst events.
* **Analysis:** High-frequency TXT queries and IPv6-over-IPv4 tunneling are classic indicators of Command & Control (C2) beaconing or firewall evasion.

---

## 3. Indicators of Compromise (IoCs)
* **Suspicious Internal IPs:** `192.168.202.83`, `192.168.202.76`, `192.168.202.93`, `10.[x].17.210` *(replace [x] with exact octet from your screenshot)*
* **Target Subnet Scanned:** `44.206.[x].0/24`
* **Queried Hostname:** `HPE8AA67[...]`

---

## 4. Containment & Remediation Recommendations
1. **Isolate & Triage:** Quarantine `192.168.202.83` and `192.168.202.93` via EDR to inspect running processes and scheduled tasks.
2. **Disable Legacy Protocols:** Disable LLMNR and NBT-NS via Group Policy across Windows endpoints to eliminate NTLMv2 hash capture risks.
3. **Block Evasion Channels:** Block unauthorized IPv6-over-IPv4 transition protocols (Protocol 41 / Teredo) at the perimeter firewall and inspect outbound DNS TXT payload sizes.
