from simulation.live_traffic import capture_live_traffic
from response.self_healing import apply_healing, get_system_state
from session_store import load_session, save_session
from datetime import datetime, timedelta
import time


def get_risk_score(severity):
    if severity == "High":
        return 90
    elif severity == "Medium":
        return 60
    elif severity == "Low":
        return 30
    return 0


def get_action(severity):
    if severity == "High":
        return "Blocked IP"
    elif severity == "Medium":
        return "Rate Limited"
    elif severity == "Low":
        return "Warning Generated"
    return "-"


def _build_record(i, pkt, label):
    """Convert a captured packet + label into a dashboard record."""
    is_attack    = label == 1
    severity     = pkt["severity"]    if is_attack else "-"
    reason       = pkt["reason"]      if is_attack else "-"
    attack_type  = pkt["attack_type"] if is_attack else pkt["protocol"]
    risk_score   = get_risk_score(severity) if is_attack else 0
    action       = get_action(severity)     if is_attack else "-"
    current_time = time.strftime("%H:%M:%S")

    return {
        "index":         i,
        "node":          pkt["src_ip"],
        "device":        pkt["src_ip"],
        "status":        "Attack" if is_attack else "Healthy",
        "feature1":      pkt["length"],
        "feature2":      pkt["dst_port"],
        "attack_type":   attack_type,
        "severity":      severity,
        "action":        action,
        "reason":        reason,
        "detected_time": current_time,
        "healed_time":   current_time if is_attack else "-",
        "risk_score":    risk_score
    }


def _process_new_records(new_records, attack_summary, severity_summary, timeline):
    """Merge new records into existing summaries. Returns updated counts."""
    attacks_detected  = 0
    attacks_mitigated = 0

    for r in new_records:
        if r["status"] != "Attack":
            continue

        attacks_detected  += 1
        attacks_mitigated += 1

        attack_type = r["attack_type"]
        severity    = r["severity"]

        attack_summary[attack_type]  = attack_summary.get(attack_type, 0) + 1
        severity_summary[severity]   = severity_summary.get(severity, 0) + 1

        try:
            base_time = datetime.strptime(r["detected_time"], "%H:%M:%S")
        except Exception:
            base_time = datetime.now()

        events = [
            ("Suspicious traffic detected",  base_time),
            ("AI anomaly detected",           base_time + timedelta(seconds=1)),
            (f"{attack_type} classified",     base_time + timedelta(seconds=2)),
            (r["action"],                     base_time + timedelta(seconds=3))
        ]
        for event, time_obj in events:
            time_str = time_obj.strftime("%H:%M:%S")
            timeline[time_str] = timeline.get(time_str, 0) + 1

    return attacks_detected, attacks_mitigated


def run_anomaly_detection(interface="Wi-Fi", topup_packets=50):
    """
    Startup strategy:
      1. Load last session from disk instantly
      2. Capture fresh Wireshark packets and merge on top
      3. Dashboard always starts populated — never from zero
    """

    # ── Step 1: Load saved session ──────────────────────────────────────────
    session = load_session()

    if session:
        records          = session["records"]
        attack_summary   = session["attack_summary"]
        severity_summary = session["severity_summary"]
        timeline         = session["timeline"]
        system_state     = session["system_state"]
        next_index       = max((r["index"] for r in records), default=0) + 1
        print(f"[Startup] Restored {len(records)} records from last session.")
    else:
        records          = []
        attack_summary   = {}
        severity_summary = {}
        timeline         = {}
        system_state     = {}
        next_index       = 1

    # ── Step 2: Top-up with fresh Wireshark packets ─────────────────────────
    print(f"[Startup] Capturing {topup_packets} fresh packets from {interface}...")
    try:
        data, labels, details = capture_live_traffic(
            interface=interface,
            limit=topup_packets
        )

        if data is not None and details:
            new_records = [
                _build_record(next_index + i, pkt, label)
                for i, (pkt, label) in enumerate(zip(details, labels))
            ]

            # Merge and keep last 200
            records = (records + new_records)[-200:]

            new_attacks, new_mitigated = _process_new_records(
                new_records, attack_summary, severity_summary, timeline
            )

            system_state["attacks_detected"]  = system_state.get("attacks_detected", 0)  + new_attacks
            system_state["attacks_mitigated"] = system_state.get("attacks_mitigated", 0) + new_mitigated
            system_state["total_traffic"]     = system_state.get("total_traffic", 0)     + len(new_records)

            print(f"[Startup] Added {len(new_records)} fresh packets — {new_attacks} new attacks.")
        else:
            print("[Startup] No fresh packets — using saved session only.")

    except Exception as e:
        print(f"[Startup] Wireshark capture failed: {e} — using saved session only.")

    # ── Step 3: Healing state ────────────────────────────────────────────────
    healing_state = get_system_state()
    system_state.setdefault("blacklisted_ips", healing_state["blacklisted_ips"])
    system_state.setdefault("isolated_nodes",  healing_state["isolated_nodes"])
    system_state.setdefault("total_mitigated", healing_state["total_mitigated"])
    system_state.setdefault("total_traffic",   len(records))

    # ── Step 4: Save merged result immediately ───────────────────────────────
    save_session(records, attack_summary, severity_summary, timeline, system_state)

    print(f"[Startup] Ready — {len(records)} total records on dashboard.")
    return records, attack_summary, severity_summary, timeline, system_state