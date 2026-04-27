# Aegis Threat Mitigation Knowledge Base

### 1. TCP SYN Flood (Denial of Service)
* **Description:** An attacker rapidly initiates TCP connections using the SYN flag to exhaust server resources.
* **Snort Detection Signature:** Contains "BAD-TRAFFIC loopback traffic" or "BAD-TRAFFIC same SRC/DST" with the {TCP} protocol.
* **Defense Rule:** `iptables -A INPUT -p tcp --syn -s 127.0.0.1 -j DROP`

### 2. ICMP Ping Flood (Denial of Service)
* **Description:** A high volume of ICMP Echo Request packets (pings) from a single source, intended to overwhelm the target's network capacity.
* **Snort Detection Signature:** Contains "ICMP PING" or involves high volumes of {ICMP} traffic.
* **Defense Rule:** `iptables -A INPUT -p icmp -s 127.0.0.1 -j DROP`

### 3. UDP Flood (Denial of Service)
* **Description:** A massive number of UDP packets sent to random ports, forcing the system to check for listening applications and exhausting resources.
* **Snort Detection Signature:** Involves high volumes of {UDP} traffic.
* **Defense Rule:** `iptables -A INPUT -p udp -s 127.0.0.1 -j DROP`

### 4. TCP XMAS Tree Flood (Advanced DoS / Recon)
* **Description:** An attacker sets the FIN, PSH, and URG flags in a TCP packet to bypass simple firewalls and confuse the target system.
* **Snort Detection Signature:** Contains abnormal TCP flag combinations.
* **Defense Rule:** `iptables -A INPUT -p tcp --tcp-flags ALL FIN,PSH,URG -s 127.0.0.1 -j DROP`