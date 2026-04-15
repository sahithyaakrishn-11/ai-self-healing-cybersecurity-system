from datetime import datetime


def generate_summary(metrics):
    """
    Generates a human-readable text summary of the system state.
    Useful for logs, reports, and the dashboard status section.
    """

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"AI Self-Healing Cybersecurity System — Status Report",
        f"Generated at: {timestamp}",
        f"{'='*50}",
        f"Total Traffic Analysed : {metrics['total_traffic']} packets",
        f"Attacks Detected        : {metrics['attacks_detected']}",
        f"Attacks Mitigated       : {metrics['attacks_mitigated']}",
        f"Healthy Traffic         : {metrics['healthy_traffic']} packets",
        f"Detection Rate          : {metrics['detection_rate']}%",
        f"Healing Rate            : {metrics['healing_rate']}%",
        f"{'='*50}",
        f"Severity Breakdown:",
        f"  High   : {metrics['high_severity']}",
        f"  Medium : {metrics['medium_severity']}",
        f"  Low    : {metrics['low_severity']}",
        f"{'='*50}",
        f"Self-Healing Actions:",
        f"  Blacklisted IPs    : {metrics['blacklisted_ips_count']}",
        f"  Isolated Nodes     : {metrics['isolated_nodes_count']}",
        f"  Rate Limited Nodes : {metrics['rate_limited_count']}",
        f"{'='*50}",
    ]

    return "\n".join(lines)


def get_system_status(metrics):
    """
    Returns a simple status label based on current metrics.
    Used for the dashboard status indicator.
    """

    if metrics["high_severity"] > 5:
        return "CRITICAL"
    elif metrics["attacks_detected"] > 20:
        return "WARNING"
    elif metrics["attacks_detected"] > 0:
        return "MONITORING"
    else:
        return "NORMAL"


def get_status_color(status):
    """
    Returns a color code for each status level.
    """

    colors = {
        "CRITICAL": "#e74c3c",
        "WARNING": "#e67e22",
        "MONITORING": "#3498db",
        "NORMAL": "#2ecc71"
    }

    return colors.get(status, "#888888")