import random
import time
from datetime import datetime, timedelta

# ── Attack definitions ───────────────────────────────────────────────────────
ATTACK_PROFILES = [
    {
        "attack_type": "DDoS",
        "severity":    "High",
        "reason":      "Traffic spike — bandwidth threshold exceeded (UDP flood detected)",
        "action":      "Blocked IP",
        "risk_score":  90,
        "src_ips":     ["45.33.32.156", "198.51.100.22", "203.0.113.45", "172.16.254.1"],
        "protocol":    "UDP",
    },
    {
        "attack_type": "DDoS",
        "severity":    "Medium",
        "reason":      "Elevated UDP packet rate from external source",
        "action":      "Rate Limited",
        "risk_score":  60,
        "src_ips":     ["91.108.4.10", "149.154.167.99", "157.240.22.35"],
        "protocol":    "UDP",
    },
    {
        "attack_type": "Port Scan",
        "severity":    "High",
        "reason":      "Rapid sequential port probing detected across multiple ports",
        "action":      "Blocked IP",
        "risk_score":  90,
        "src_ips":     ["185.220.101.5", "194.165.16.4", "80.82.77.139"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "Port Scan",
        "severity":    "Low",
        "reason":      "Small TCP probe to admin port — possible reconnaissance",
        "action":      "Warning Generated",
        "risk_score":  30,
        "src_ips":     ["176.9.0.207", "5.188.62.214", "92.118.160.5"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "Brute Force",
        "severity":    "High",
        "reason":      "Multiple failed SSH login attempts from single IP",
        "action":      "Blocked IP",
        "risk_score":  90,
        "src_ips":     ["103.207.39.212", "45.142.212.100", "194.87.68.5"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "Brute Force",
        "severity":    "Medium",
        "reason":      "Repeated authentication failures detected on port 22",
        "action":      "Rate Limited",
        "risk_score":  60,
        "src_ips":     ["62.210.180.228", "185.176.27.132", "91.92.109.3"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "SQL Injection",
        "severity":    "High",
        "reason":      "Malformed SQL pattern detected in HTTP request payload",
        "action":      "Blocked IP",
        "risk_score":  90,
        "src_ips":     ["198.199.67.22", "167.99.12.11", "159.89.143.10"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "SQL Injection",
        "severity":    "Medium",
        "reason":      "Suspicious query string pattern in web request",
        "action":      "Rate Limited",
        "risk_score":  60,
        "src_ips":     ["138.68.45.100", "178.62.198.17", "46.101.119.22"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "Bot Traffic",
        "severity":    "Medium",
        "reason":      "Automated request pattern detected — non-human browsing behaviour",
        "action":      "Rate Limited",
        "risk_score":  60,
        "src_ips":     ["157.55.39.25", "66.249.66.1", "40.77.167.82"],
        "protocol":    "TCP",
    },
    {
        "attack_type": "Bot Traffic",
        "severity":    "Low",
        "reason":      "Periodic automated requests consistent with web scraping",
        "action":      "Warning Generated",
        "risk_score":  30,
        "src_ips":     ["54.36.148.100", "209.17.96.70", "185.191.171.9"],
        "protocol":    "TCP",
    },
]

# Counter to spread attack types across injections
_injection_counter = {"n": 0}


def generate_attack_packet(index, detected_time=None):
    """Pick a diverse attack profile and return a dashboard record."""
    # Cycle through profiles so all types appear over time
    profile = ATTACK_PROFILES[_injection_counter["n"] % len(ATTACK_PROFILES)]
    _injection_counter["n"] += 1

    src_ip = random.choice(profile["src_ips"])
    ts     = detected_time or time.strftime("%H:%M:%S")

    return {
        "index":         index,
        "node":          src_ip,
        "device":        src_ip,
        "status":        "Attack",
        "attack_type":   profile["attack_type"],
        "severity":      profile["severity"],
        "feature1":      round(random.uniform(200, 1500), 2),
        "feature2":      round(random.uniform(1, 65535), 2),
        "risk_score":    profile["risk_score"],
        "reason":        profile["reason"],
        "action":        profile["action"],
        "detected_time": ts,
        "healed_time":   ts,
        "protocol":      profile["protocol"],
    }


def generate_seed_history(total=80):
    """
    Generate a realistic mix of 80 records for pre-populating history.
    Ratio: ~65% healthy, ~35% attacks (spread across all types & severities).
    """
    records          = []
    attack_summary   = {}
    severity_summary = {}
    timeline         = {}

    base_time = datetime.now() - timedelta(minutes=total * 0.5)
    atk_idx   = 0  # separate counter so seed uses all profiles evenly

    for i in range(1, total + 1):
        base_time += timedelta(seconds=random.randint(3, 15))
        ts = base_time.strftime("%H:%M:%S")

        # ~35% chance of attack
        if random.random() < 0.35:
            profile  = ATTACK_PROFILES[atk_idx % len(ATTACK_PROFILES)]
            atk_idx += 1
            src_ip   = random.choice(profile["src_ips"])

            record = {
                "index":         i,
                "node":          src_ip,
                "device":        src_ip,
                "status":        "Attack",
                "attack_type":   profile["attack_type"],
                "severity":      profile["severity"],
                "feature1":      round(random.uniform(200, 1500), 2),
                "feature2":      round(random.uniform(1, 65535), 2),
                "risk_score":    profile["risk_score"],
                "reason":        profile["reason"],
                "action":        profile["action"],
                "detected_time": ts,
                "healed_time":   ts,
                "protocol":      profile["protocol"],
            }

            attack_summary[profile["attack_type"]]  = attack_summary.get(profile["attack_type"], 0) + 1
            severity_summary[profile["severity"]]   = severity_summary.get(profile["severity"], 0) + 1

            # Timeline events
            bt = base_time
            for event, t_obj in [
                ("Suspicious traffic detected", bt),
                ("AI anomaly detected",          bt + timedelta(seconds=1)),
                (f"{profile['attack_type']} classified", bt + timedelta(seconds=2)),
                (profile["action"],              bt + timedelta(seconds=3)),
            ]:
                tk = t_obj.strftime("%H:%M:%S")
                timeline[tk] = timeline.get(tk, 0) + 1

        else:
            # Healthy packet — use realistic private/CDN IPs
            src_ip = random.choice([
                "192.168.0.3", "192.168.0.10", "192.168.0.105",
                "2406:7400:1c3:20bb:c03e:2205:9d69:37c7",
                "fe80::b219:21ff:fe2f:9cf6", "2607:6bc0::10"
            ])
            protocol = random.choice(["TCP", "UDP", "OTHER"])
            record = {
                "index":         i,
                "node":          src_ip,
                "device":        src_ip,
                "status":        "Healthy",
                "attack_type":   protocol,
                "severity":      "-",
                "feature1":      round(random.uniform(40, 800), 2),
                "feature2":      round(random.uniform(1, 1024), 2),
                "risk_score":    0,
                "reason":        "-",
                "action":        "-",
                "detected_time": ts,
                "healed_time":   "-",
                "protocol":      protocol,
            }

        records.append(record)

    attacks_detected  = sum(1 for r in records if r["status"] == "Attack")
    attacks_mitigated = attacks_detected

    system_state = {
        "attacks_detected":  attacks_detected,
        "attacks_mitigated": attacks_mitigated,
        "total_traffic":     len(records),
        "blacklisted_ips":   [r["device"] for r in records if r["status"] == "Attack"],
        "isolated_nodes":    [],
        "total_mitigated":   attacks_mitigated,
    }

    return records, attack_summary, severity_summary, timeline, system_state