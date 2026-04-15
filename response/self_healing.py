blacklisted_ips = []
isolated_nodes = []
rate_limited_nodes = []
total_mitigated = 0


def apply_healing(attack_type, severity, node_id):

    global total_mitigated

    if attack_type == "DDoS":
        ip = f"IP_{node_id}"
        node = f"Node_{node_id}"
        if ip not in blacklisted_ips:
            blacklisted_ips.append(ip)
        if node not in isolated_nodes:
            isolated_nodes.append(node)
        action = "IP Blacklisted & Node Isolated"

    elif attack_type == "Port Scan":
        ip = f"IP_{node_id}"
        if ip not in blacklisted_ips:
            blacklisted_ips.append(ip)
        action = "IP Blacklisted"

    elif attack_type == "Brute Force":
        ip = f"IP_{node_id}"
        if ip not in blacklisted_ips:
            blacklisted_ips.append(ip)
        action = "IP Blacklisted & Login Blocked"

    elif attack_type == "SQL Injection":
        node = f"Node_{node_id}"
        if node not in isolated_nodes:
            isolated_nodes.append(node)
        action = "DB Node Isolated & Query Blocked"

    elif attack_type == "Bot Traffic":
        node = f"Node_{node_id}"
        if node not in rate_limited_nodes:
            rate_limited_nodes.append(node)
        action = "Rate Limiting Applied"

    elif severity == "High":
        ip = f"IP_{node_id}"
        if ip not in blacklisted_ips:
            blacklisted_ips.append(ip)
        action = "IP Blacklisted"

    elif severity == "Medium":
        node = f"Node_{node_id}"
        if node not in rate_limited_nodes:
            rate_limited_nodes.append(node)
        action = "Rate Limiting Applied"

    else:
        action = "Warning Generated"

    total_mitigated += 1

    return action


def get_system_state():

    return {
        "blacklisted_ips": blacklisted_ips,
        "isolated_nodes": isolated_nodes,
        "rate_limited_nodes": rate_limited_nodes,
        "total_mitigated": total_mitigated
    }