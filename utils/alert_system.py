def generate_alert(record):

    if record["severity"] == "High":

        alert = {
            "packet_id": record["index"],
            "attack_type": record["attack_type"],
            "severity": record["severity"],
            "action": record["action"]
        }

        return alert

    return None