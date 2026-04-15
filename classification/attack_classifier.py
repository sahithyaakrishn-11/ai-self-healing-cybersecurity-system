ATTACK_THRESHOLDS = {
    "DDoS": {"feature1_min": 90, "feature2_min": 90},
    "Port Scan": {"feature1_min": 70, "feature2_max": 50},
    "Brute Force": {"feature1_max": 60, "feature2_min": 80},
    "SQL Injection": {"feature1_min": 60, "feature2_min": 60},
    "Bot Traffic": {"feature1_max": 50, "feature2_max": 50},
}


def classify_attack(feature1, feature2):
    """
    Classifies attack type based on traffic features.
    feature1 → packet size / bandwidth usage
    feature2 → connection frequency / request rate
    """

    if feature1 >= 90 and feature2 >= 90:
        return "DDoS"

    elif feature1 >= 70 and feature2 <= 50:
        return "Port Scan"

    elif feature1 <= 60 and feature2 >= 80:
        return "Brute Force"

    elif 60 <= feature1 <= 85 and 60 <= feature2 <= 85:
        return "SQL Injection"

    elif feature1 <= 50 and feature2 <= 50:
        return "Bot Traffic"

    else:
        return "Unknown Attack"


def classify_bulk(records):
    """
    Classifies attack type for a list of records.
    Only processes records with status == Attack.
    """

    for r in records:
        if r["status"] == "Attack":
            r["attack_type"] = classify_attack(r["feature1"], r["feature2"])

    return records


def get_attack_summary(records):
    """
    Returns a count of each attack type.
    """

    summary = {}

    for r in records:
        if r["status"] == "Attack":
            attack = r.get("attack_type", "Unknown")
            summary[attack] = summary.get(attack, 0) + 1

    return summary