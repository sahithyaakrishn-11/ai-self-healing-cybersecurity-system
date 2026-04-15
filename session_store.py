import json
import os

HISTORY_FILE = "traffic_history.json"
MAX_STORED   = 100  # max records to persist


def save_session(records, attack_summary, severity_summary, timeline, system_state):
    """Save current session traffic to disk."""
    try:
        payload = {
            "records":          records[-MAX_STORED:],
            "attack_summary":   attack_summary,
            "severity_summary": severity_summary,
            "timeline":         timeline,
            "system_state":     system_state
        }
        with open(HISTORY_FILE, "w") as f:
            json.dump(payload, f)
        print(f"[Session] Saved {len(records)} records to {HISTORY_FILE}")
    except Exception as e:
        print(f"[Session] Save failed: {e}")


def load_session():
    """Load previous session traffic from disk. Returns None if not found."""
    if not os.path.exists(HISTORY_FILE):
        print("[Session] No history file found — starting fresh.")
        return None

    try:
        with open(HISTORY_FILE, "r") as f:
            payload = json.load(f)
        records = payload.get("records", [])
        print(f"[Session] Loaded {len(records)} records from {HISTORY_FILE}")
        return payload
    except Exception as e:
        print(f"[Session] Load failed: {e} — starting fresh.")
        return None