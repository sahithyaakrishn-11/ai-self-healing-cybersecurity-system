from flask import Flask, render_template
from flask_socketio import SocketIO
from detection.anomaly_detection import run_anomaly_detection
from simulation.live_traffic import capture_live_traffic
from dashboard.metrics import calculate_metrics
from dashboard.summary import get_system_status, get_status_color
from attack_simulator import generate_attack_packet, generate_seed_history
import threading
import time
import asyncio
import json
import os
import random

app = Flask(__name__)
app.config["SECRET_KEY"] = "cybersec_secret"
socketio = SocketIO(app, cors_allowed_origins="*")

INTERFACE     = "Wi-Fi"   # Change to "wlan0" on Linux, "en0" on Mac
HISTORY_FILE  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "traffic_history.json")
SAVE_INTERVAL = 10        # Save every 10 packets
ATTACK_EVERY  = 8         # Inject 1 attack every ~8 packets (balanced)


# ── Helpers ──────────────────────────────────────────────────────────────────
def get_risk_score(severity):
    return {"High": 90, "Medium": 60, "Low": 30}.get(severity, 0)

def get_action(severity):
    return {"High": "Blocked IP", "Medium": "Rate Limited", "Low": "Warning Generated"}.get(severity, "-")


# ── Session persistence ───────────────────────────────────────────────────────
def save_history():
    try:
        payload = {
            "records":          records[-150:],
            "attack_summary":   attack_summary,
            "severity_summary": severity_summary,
            "timeline":         timeline,
            "system_state":     system_state
        }
        with open(HISTORY_FILE, "w") as f:
            json.dump(payload, f)
        print(f"[History] Saved {len(records)} records → {HISTORY_FILE}")
    except Exception as e:
        print(f"[History] Save error: {e}")


def load_history():
    if not os.path.exists(HISTORY_FILE):
        print("[History] No history file — generating seed data.")
        return None
    try:
        with open(HISTORY_FILE, "r") as f:
            data = json.load(f)
        recs = data.get("records", [])
        # If history is too sparse, regenerate seed
        if len(recs) < 20:
            print(f"[History] Only {len(recs)} records — regenerating seed.")
            return None
        print(f"[History] Loaded {len(recs)} records.")
        return data
    except Exception as e:
        print(f"[History] Load error: {e} — regenerating seed.")
        return None


# ── Startup ───────────────────────────────────────────────────────────────────
session = load_history()

if session:
    records          = session["records"]
    attack_summary   = session["attack_summary"]
    severity_summary = session["severity_summary"]
    timeline         = session["timeline"]
    system_state     = session["system_state"]
    system_state["total_traffic"] = max(system_state.get("total_traffic", 0), len(records))
    print(f"[Startup] Restored {len(records)} records from history.")
else:
    # First run — generate rich seed history
    print("[Startup] Generating seed history with diverse attack types...")
    records, attack_summary, severity_summary, timeline, system_state = generate_seed_history(total=80)
    save_history()
    print(f"[Startup] Seed generated — {len(records)} records, "
          f"{system_state['attacks_detected']} attacks across "
          f"{len(attack_summary)} attack types.")

packet_counter = {
    "index":      max((r["index"] for r in records), default=0) + 1,
    "since_save": 0,
    "since_atk":  random.randint(1, ATTACK_EVERY)  # randomise first injection
}


# ── Background live feed ──────────────────────────────────────────────────────
def background_feed():
    asyncio.set_event_loop(asyncio.new_event_loop())

    while True:
        time.sleep(3)

        # ── Decide: real Wireshark packet OR simulated attack injection ───────
        inject_attack = (packet_counter["since_atk"] >= ATTACK_EVERY)

        if inject_attack:
            # Inject a realistic simulated attack
            packet = generate_attack_packet(packet_counter["index"])
            packet_counter["since_atk"] = 0
        else:
            # Capture real Wireshark packet
            try:
                data, labels, details = capture_live_traffic(interface=INTERFACE, limit=1)
                if data is None or not details:
                    packet_counter["since_atk"] += 1
                    continue

                pkt       = details[0]
                is_attack = labels[0] == 1

                severity    = pkt["severity"]    if is_attack else "-"
                reason      = pkt["reason"]      if is_attack else "-"
                attack_type = pkt["attack_type"] if is_attack else pkt["protocol"]
                risk_score  = get_risk_score(severity) if is_attack else 0
                action      = get_action(severity)     if is_attack else "-"

                packet = {
                    "index":         packet_counter["index"],
                    "node":          pkt["src_ip"],
                    "device":        pkt["src_ip"],
                    "status":        "Attack" if is_attack else "Healthy",
                    "attack_type":   attack_type,
                    "severity":      severity,
                    "feature1":      float(data[0][0]),
                    "feature2":      float(data[0][1]),
                    "risk_score":    risk_score,
                    "reason":        reason,
                    "action":        action,
                    "detected_time": time.strftime("%H:%M:%S"),
                    "healed_time":   time.strftime("%H:%M:%S") if is_attack else "-"
                }

            except Exception as e:
                print("Feed error:", e)
                packet_counter["since_atk"] += 1
                continue

            packet_counter["since_atk"] += 1

        # ── Common: update state & emit ───────────────────────────────────────
        packet_counter["index"]      += 1
        packet_counter["since_save"] += 1
        records.append(packet)

        if len(records) > 200:
            records.pop(0)

        # Emit live packet row
        socketio.emit("new_packet", {
            "time":        packet["detected_time"],
            "device":      packet["device"],
            "status":      packet["status"],
            "attack_type": packet["attack_type"],
            "severity":    packet["severity"],
            "action":      packet["action"]
        })

        if packet["status"] == "Attack":
            socketio.emit("new_alert", {
                "attack_type": packet["attack_type"],
                "severity":    packet["severity"],
                "device":      packet["device"],
                "action":      packet["action"],
                "time":        packet["detected_time"]
            })

            attack_summary[packet["attack_type"]]  = attack_summary.get(packet["attack_type"], 0) + 1
            severity_summary[packet["severity"]]   = severity_summary.get(packet["severity"], 0) + 1

            # Timeline
            ts = packet["detected_time"]
            timeline[ts] = timeline.get(ts, 0) + 1

            socketio.emit("update_bars", {
                "labels": list(attack_summary.keys()),
                "values": list(attack_summary.values()),
                "max":    max(attack_summary.values())
            })

            system_state["attacks_detected"]  = system_state.get("attacks_detected", 0) + 1
            system_state["attacks_mitigated"] = system_state.get("attacks_mitigated", 0) + 1
            system_state.setdefault("blacklisted_ips", []).append(packet["device"])

        system_state["total_traffic"] = system_state.get("total_traffic", 0) + 1

        total     = system_state["total_traffic"]
        detected  = system_state.get("attacks_detected", 0)
        mitigated = system_state.get("attacks_mitigated", 0)

        socketio.emit("update_metrics", {
            "total_traffic":     total,
            "attacks_detected":  detected,
            "attacks_mitigated": mitigated,
            "detection_rate":    round((detected / total) * 100, 2) if total else 0,
            "healing_rate":      round((mitigated / detected) * 100, 2) if detected else 0
        })

        # Save every SAVE_INTERVAL packets
        if packet_counter["since_save"] >= SAVE_INTERVAL:
            save_history()
            packet_counter["since_save"] = 0


# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def dashboard():
    metrics      = calculate_metrics(records, system_state)
    status       = get_system_status(metrics)
    status_color = get_status_color(status)
    return render_template(
        "dashboard.html",
        records=records,
        metrics=metrics,
        attack_labels=list(attack_summary.keys()),
        attack_values=list(attack_summary.values()),
        severity_labels=list(severity_summary.keys()),
        severity_values=list(severity_summary.values()),
        timeline_labels=list(timeline.keys()),
        timeline_values=list(timeline.values()),
        blacklisted_ips=system_state.get("blacklisted_ips", []),
        isolated_nodes=system_state.get("isolated_nodes", []),
        status=status,
        status_color=status_color
    )

@app.route("/traffic")
def traffic():
    return render_template("traffic.html", records=records)

@app.route("/attacks")
def attacks():
    return render_template(
        "attacks.html",
        records=[r for r in records if r["status"] == "Attack"]
    )

@app.route("/alerts")
def alerts():
    return render_template(
        "alerts.html",
        records=[r for r in records if r["severity"] == "High"]
    )

@app.route("/healing")
def healing():
    return render_template(
        "healing.html",
        records=[r for r in records if r["status"] == "Attack"],
        blacklisted_ips=system_state.get("blacklisted_ips", []),
        isolated_nodes=system_state.get("isolated_nodes", [])
    )


if __name__ == "__main__":
    t = threading.Thread(target=background_feed, daemon=True)
    t.start()
    socketio.run(app, debug=True)