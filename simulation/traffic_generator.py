import random
from datetime import datetime, timedelta


NODES = {
    1: "Firewall",
    2: "Router",
    3: "Web Server",
    4: "Database Server",
    5: "Workstation",
    6: "Mail Server",
    7: "File Server",
    8: "Employee Laptop",
    9: "IoT Device",
    10: "Backup Server"
}

ATTACK_TYPES = [
    "Port Scan",
    "DDoS",
    "Brute Force",
    "SQL Injection",
    "Bot Traffic"
]

REASONS = {
    "Port Scan":     "Abnormal port scanning behaviour detected",
    "DDoS":          "Traffic spike — bandwidth threshold exceeded",
    "Brute Force":   "Multiple failed login attempts detected",
    "SQL Injection": "Suspicious query pattern in request",
    "Bot Traffic":   "Automated request pattern detected"
}

# Burst state (shared across single packet calls)
_burst_state = {
    "node": None,
    "attack": None,
    "remaining": 0
}


def generate_single_packet(index):
    """
    Generates a single traffic packet.
    Used by the background thread for real-time feed.
    """

    current_time = datetime.now().strftime("%H:%M:%S")
    node = random.randint(1, 10)

    # Burst logic
    if _burst_state["remaining"] > 0 and node == _burst_state["node"]:
        status = "Attack"
        attack_type = _burst_state["attack"]
        _burst_state["remaining"] -= 1
    else:
        if random.random() < 0.92:
            status = "Healthy"
            attack_type = "-"
        else:
            status = "Attack"
            attack_type = random.choice(ATTACK_TYPES)
            _burst_state["node"] = node
            _burst_state["attack"] = attack_type
            _burst_state["remaining"] = random.randint(3, 6)

    if status == "Attack":
        severity = random.choice(["Low", "Medium", "High"])

        if severity == "High":
            action = "Blocking IP & Isolating Node"
        elif severity == "Medium":
            action = "Rate Limiting"
        else:
            action = "Warning Generated"

        reason = REASONS.get(attack_type, "Suspicious packet flow")
        healed_time = (
            datetime.now() + timedelta(seconds=random.randint(5, 15))
        ).strftime("%H:%M:%S")

    else:
        severity   = "-"
        action     = "-"
        reason     = "-"
        healed_time = "-"

    return {
        "index":         index,
        "node":          node,
        "device":        NODES[node],
        "status":        status,
        "feature1":      round(random.uniform(20, 120), 2),
        "feature2":      round(random.uniform(20, 120), 2),
        "attack_type":   attack_type,
        "severity":      severity,
        "action":        action,
        "reason":        reason,
        "detected_time": current_time,
        "healed_time":   healed_time,
        "risk_score":    0
    }


def generate_live_traffic(total_packets=200):
    """
    Generates a full batch of traffic records at startup.
    """

    records = []
    current_time = datetime.now().replace(microsecond=0)

    burst_node = None
    burst_remaining = 0
    burst_attack = None

    for i in range(total_packets):

        current_time += timedelta(seconds=random.randint(2, 20))
        node = random.randint(1, 10)

        if burst_remaining > 0 and node == burst_node:
            status = "Attack"
            attack_type = burst_attack
            burst_remaining -= 1
        else:
            if random.random() < 0.92:
                status = "Healthy"
                attack_type = "-"
            else:
                status = "Attack"
                attack_type = random.choice(ATTACK_TYPES)
                burst_node = node
                burst_attack = attack_type
                burst_remaining = random.randint(3, 6)

        if status == "Attack":
            severity = random.choice(["Low", "Medium", "High"])

            if severity == "High":
                action = "Blocking IP & Isolating Node"
            elif severity == "Medium":
                action = "Rate Limiting"
            else:
                action = "Warning Generated"

            reason = REASONS.get(attack_type, "Suspicious packet flow")
            healed_time = (
                current_time + timedelta(seconds=random.randint(5, 15))
            ).strftime("%H:%M:%S")

        else:
            severity    = "-"
            action      = "-"
            reason      = "-"
            healed_time = "-"

        records.append({
            "index":         i + 1,
            "node":          node,
            "device":        NODES[node],
            "status":        status,
            "feature1":      round(random.uniform(20, 120), 2),
            "feature2":      round(random.uniform(20, 120), 2),
            "attack_type":   attack_type,
            "severity":      severity,
            "action":        action,
            "reason":        reason,
            "detected_time": current_time.strftime("%H:%M:%S"),
            "healed_time":   healed_time,
            "risk_score":    0
        })

    return records