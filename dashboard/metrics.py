def calculate_metrics(records, system_state):
    """
    Calculates all dashboard metrics from records and system state.
    Returns a clean metrics dictionary for the frontend.
    """

    total_traffic = len(records)
    attacks_detected = system_state.get("attacks_detected", 0)
    attacks_mitigated = system_state.get("attacks_mitigated", 0)
    blacklisted_ips = system_state.get("blacklisted_ips", [])
    isolated_nodes = system_state.get("isolated_nodes", [])
    rate_limited_nodes = system_state.get("rate_limited_nodes", [])

    detection_rate = (
        round((attacks_detected / total_traffic) * 100, 2)
        if total_traffic else 0
    )

    healing_rate = (
        round((attacks_mitigated / attacks_detected) * 100, 2)
        if attacks_detected else 0
    )

    healthy_traffic = total_traffic - attacks_detected
    healthy_rate = (
        round((healthy_traffic / total_traffic) * 100, 2)
        if total_traffic else 0
    )

    high_severity = sum(1 for r in records if r.get("severity") == "High")
    medium_severity = sum(1 for r in records if r.get("severity") == "Medium")
    low_severity = sum(1 for r in records if r.get("severity") == "Low")

    return {
        "total_traffic": total_traffic,
        "attacks_detected": attacks_detected,
        "attacks_mitigated": attacks_mitigated,
        "healthy_traffic": healthy_traffic,
        "detection_rate": detection_rate,
        "healing_rate": healing_rate,
        "healthy_rate": healthy_rate,
        "high_severity": high_severity,
        "medium_severity": medium_severity,
        "low_severity": low_severity,
        "blacklisted_ips_count": len(blacklisted_ips),
        "isolated_nodes_count": len(isolated_nodes),
        "rate_limited_count": len(rate_limited_nodes),
        "blacklisted_ips": blacklisted_ips,
        "isolated_nodes": isolated_nodes,
        "rate_limited_nodes": rate_limited_nodes
    }