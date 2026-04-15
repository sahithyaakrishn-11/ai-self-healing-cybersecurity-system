import datetime
import os


log_file = "logs/attack_log.txt"


def log_attack(index, attack_type, severity, action):

    os.makedirs("logs", exist_ok=True)

    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log_entry = (
        f"[{timestamp}] "
        f"Index:{index} | "
        f"Attack:{attack_type} | "
        f"Severity:{severity} | "
        f"Action:{action}\n"
    )

    with open(log_file, "a") as file:
        file.write(log_entry)


def clear_logs():

    if os.path.exists(log_file):
        open(log_file, "w").close()


def read_logs(limit=100):

    if not os.path.exists(log_file):
        return []

    with open(log_file, "r") as f:
        lines = f.readlines()

    return [line.strip() for line in lines[-limit:] if line.strip()]