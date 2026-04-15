def calculate_metrics(records):

    total = len(records)

    attacks = [r for r in records if r["status"] == "Attack"]

    detected = len(attacks)

    healed = [r for r in attacks if r["action"] != "-"]

    healed_count = len(healed)

    detection_rate = 0
    healing_rate = 0

    if total > 0:
        detection_rate = (detected/total)*100

    if detected > 0:
        healing_rate = (healed_count/detected)*100

    return {
        "total_traffic": total,
        "attacks_detected": detected,
        "attacks_mitigated": healed_count,
        "detection_rate": round(detection_rate,2),
        "healing_rate": round(healing_rate,2)
    }