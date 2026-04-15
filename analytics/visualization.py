import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import os


CHART_DIR = "static"


def _ensure_dir():
    os.makedirs(CHART_DIR, exist_ok=True)


def generate_attack_chart(attack_summary):

    _ensure_dir()

    labels = list(attack_summary.keys())
    values = list(attack_summary.values())

    colors = ["#e74c3c", "#e67e22", "#9b59b6", "#3498db", "#2ecc71"]

    fig, ax = plt.subplots(figsize=(6, 4))
    bars = ax.bar(labels, values, color=colors[:len(labels)], edgecolor="none")

    ax.set_title("Attack Type Distribution", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Attack Type", fontsize=10)
    ax.set_ylabel("Count", fontsize=10)
    ax.set_facecolor("#f9f9f9")
    fig.patch.set_facecolor("#ffffff")

    for bar, val in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.2,
            str(val),
            ha="center", va="bottom", fontsize=9, fontweight="bold"
        )

    plt.tight_layout()
    chart_path = f"{CHART_DIR}/attack_chart.png"
    plt.savefig(chart_path, dpi=100)
    plt.close()

    return chart_path


def generate_severity_chart(severity_summary):

    _ensure_dir()

    labels = list(severity_summary.keys())
    values = list(severity_summary.values())

    color_map = {"High": "#e74c3c", "Medium": "#e67e22", "Low": "#2ecc71"}
    colors = [color_map.get(l, "#3498db") for l in labels]

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.pie(
        values,
        labels=labels,
        autopct="%1.1f%%",
        colors=colors,
        startangle=140,
        wedgeprops={"edgecolor": "white", "linewidth": 2}
    )

    ax.set_title("Severity Distribution", fontsize=13, fontweight="bold", pad=12)
    fig.patch.set_facecolor("#ffffff")

    plt.tight_layout()
    chart_path = f"{CHART_DIR}/severity_chart.png"
    plt.savefig(chart_path, dpi=100)
    plt.close()

    return chart_path


def generate_timeline_chart(timeline):

    _ensure_dir()

    labels = list(timeline.keys())
    values = list(timeline.values())

    fig, ax = plt.subplots(figsize=(8, 3))
    ax.plot(labels, values, color="#e74c3c", linewidth=2, marker="o", markersize=4)
    ax.fill_between(range(len(values)), values, alpha=0.1, color="#e74c3c")

    ax.set_title("Attack Timeline", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Time", fontsize=10)
    ax.set_ylabel("Events", fontsize=10)
    ax.set_facecolor("#f9f9f9")
    fig.patch.set_facecolor("#ffffff")

    step = max(1, len(labels) // 8)
    ax.set_xticks(range(0, len(labels), step))
    ax.set_xticklabels(labels[::step], rotation=45, fontsize=7)

    plt.tight_layout()
    chart_path = f"{CHART_DIR}/timeline_chart.png"
    plt.savefig(chart_path, dpi=100)
    plt.close()

    return chart_path