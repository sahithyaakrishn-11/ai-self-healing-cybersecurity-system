import pyshark
import numpy as np
import ipaddress


# ── Ports that are genuinely suspicious from EXTERNAL sources ───────────────
SUSPICIOUS_PORTS = {
    4444,   # Metasploit default
    1337,   # common backdoor
    31337,  # elite/backdoor
    8888,   # common C2
    9001,   # Tor / RAT
    6666,   # IRC botnet (not 6667 — too common)
    5554,   # Sasser worm
    2745,   # Bagle worm
}

# Ports that are suspicious only with small probing packets (port scan behaviour)
SCAN_PROBE_PORTS = {22, 23, 3389, 1433, 3306, 5432, 5900, 8080}

# Known safe service ports — never flag these as attacks
SAFE_PORTS = {
    80, 443, 53, 67, 68, 123, 443, 8443,
    5353,   # mDNS
    1900,   # SSDP / UPnP
    5228,   # Google push
    443,    # HTTPS
}


def _is_private_ip(ip_str):
    """Returns True if the IP is a private/loopback/link-local address."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except Exception:
        return False


def classify_packet(length, protocol, src_ip, dst_ip, dst_port):
    """
    Classify a packet and return (is_attack, severity, reason, attack_type).

    Rules:
    - Private/gateway IPs communicating with each other → always Healthy
    - Known safe ports → always Healthy
    - Suspicious backdoor ports → High
    - Very large packets from external IPs → High (DDoS)
    - Large UDP from external → Medium (amplification)
    - Small TCP probes to admin ports → Low (port scan)
    - Everything else → Healthy
    """

    src_private = _is_private_ip(src_ip)
    dst_private = _is_private_ip(dst_ip)

    # ── Both endpoints are private (LAN traffic) → never an attack ──────────
    if src_private and dst_private:
        return False, "-", "-", "-"

    # ── Safe ports → always healthy ──────────────────────────────────────────
    if dst_port in SAFE_PORTS:
        return False, "-", "-", "-"

    # ── Backdoor / C2 ports → High ───────────────────────────────────────────
    if dst_port in SUSPICIOUS_PORTS:
        return (
            True, "High",
            f"Traffic to known backdoor/C2 port {dst_port}",
            "Port Scan"
        )

    # ── Very large packets from external source → High DDoS ──────────────────
    if length > 1400 and not src_private:
        return (
            True, "High",
            f"Oversized {protocol} packet ({length}B) from external IP — possible DDoS",
            "DDoS"
        )

    # ── Large UDP from external → Medium amplification ────────────────────────
    if protocol == "UDP" and length > 800 and not src_private:
        return (
            True, "Medium",
            f"Large UDP packet ({length}B) from external source — possible amplification attack",
            "DDoS"
        )

    # ── Small TCP probe to admin ports from external → Low port scan ──────────
    if protocol == "TCP" and dst_port in SCAN_PROBE_PORTS and length < 80 and not src_private:
        return (
            True, "Low",
            f"Small TCP probe ({length}B) to port {dst_port} — possible port scan",
            "Port Scan"
        )

    # ── Everything else → Healthy ─────────────────────────────────────────────
    return False, "-", "-", "-"


def capture_live_traffic(interface="Wi-Fi", limit=50):

    packets_data   = []
    packet_details = []
    labels         = []
    count          = 0

    try:
        capture = pyshark.LiveCapture(interface=interface)

        for packet in capture.sniff_continuously():
            try:
                length = int(packet.length)

                # Protocol
                protocol = "OTHER"
                if hasattr(packet, 'tcp'):
                    protocol = "TCP"
                elif hasattr(packet, 'udp'):
                    protocol = "UDP"

                # IPs
                src_ip = "N/A"
                dst_ip = "N/A"
                if hasattr(packet, 'ip'):
                    src_ip = packet.ip.src
                    dst_ip = packet.ip.dst
                elif hasattr(packet, 'ipv6'):
                    src_ip = packet.ipv6.src
                    dst_ip = packet.ipv6.dst

                # Destination port
                dst_port = 0
                try:
                    if hasattr(packet, 'tcp'):
                        dst_port = int(packet.tcp.dstport)
                    elif hasattr(packet, 'udp'):
                        dst_port = int(packet.udp.dstport)
                except Exception:
                    dst_port = 0

                # Numeric protocol for ML
                proto_val = {"TCP": 1, "UDP": 2}.get(protocol, 0)

                # Classify
                is_attack, severity, reason, attack_type = classify_packet(
                    length, protocol, src_ip, dst_ip, dst_port
                )

                packets_data.append([length, proto_val])
                packet_details.append({
                    "length":      length,
                    "protocol":    protocol,
                    "src_ip":      src_ip,
                    "dst_ip":      dst_ip,
                    "dst_port":    dst_port,
                    "severity":    severity,
                    "reason":      reason,
                    "attack_type": attack_type
                })
                labels.append(1 if is_attack else 0)

                count += 1
                if count >= limit:
                    break

            except Exception:
                pass

        if not packets_data:
            print("No packets captured.")
            return None, None, None

        return np.array(packets_data), labels, packet_details

    except Exception as e:
        print(f"Error capturing traffic: {e}")
        return None, None, None