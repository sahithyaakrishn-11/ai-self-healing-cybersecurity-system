def classify_severity(risk_score):
    """
    Converts a numerical risk score into a severity label.
    """

    if risk_score >= 80:
        return "High"
    elif risk_score >= 50:
        return "Medium"
    else:
        return "Low"


def get_risk_score(feature1, feature2):
    """
    Calculates a risk score from traffic features.
    Score range: 0 - 100
    """

    raw = (feature1 * 0.6) + (feature2 * 0.4)
    score = min(100, round(raw * 100 / 120))

    return score


def classify_bulk(records):
    """
    Adds risk_score and severity to all attack records.
    """

    for r in records:
        if r["status"] == "Attack":
            score = get_risk_score(r["feature1"], r["feature2"])
            r["risk_score"] = score
            r["severity"] = classify_severity(score)
        else:
            r["risk_score"] = 0
            r["severity"] = "-"

    return records


def get_severity_summary(records):
    """
    Returns a count of each severity level.
    """

    summary = {"High": 0, "Medium": 0, "Low": 0}

    for r in records:
        if r["status"] == "Attack":
            sev = r.get("severity", "Low")
            if sev in summary:
                summary[sev] += 1

    return {k: v for k, v in summary.items() if v > 0}