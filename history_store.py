import json
from pathlib import Path

HISTORY_FILE = Path(__file__).with_name("scan_history.json")


def ensure_history_store():
    if not HISTORY_FILE.exists():
        HISTORY_FILE.write_text("[]", encoding="utf-8")


def load_history():
    ensure_history_store()
    return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))


def save_history(entries):
    HISTORY_FILE.write_text(json.dumps(entries, indent=2), encoding="utf-8")


def append_scan_history(session_data, report):
    if not report or report.get("error"):
        return None

    entry = {
        "user_key": session_data.get("identifier") or session_data.get("display_name") or "anonymous",
        "display_name": session_data.get("display_name") or "Student",
        "auth_provider": session_data.get("auth_provider") or "local",
        "date": report.get("date"),
        "api_url": report.get("api_url"),
        "score": report.get("score"),
        "risk_level": report.get("risk_level"),
        "findings": report.get("findings", []),
        "timestamp": report.get("date"),
    }

    entries = load_history()
    entries.append(entry)
    save_history(entries)
    return entry


def get_user_scan_history(user_key):
    entries = [
        entry
        for entry in load_history()
        if str(entry.get("user_key", "")).lower() == str(user_key).lower()
    ]
    return sorted(entries, key=lambda item: item.get("timestamp", ""), reverse=True)


def get_dashboard_stats(user_key):
    entries = get_user_scan_history(user_key)
    if not entries:
        return {
            "total_scans": 0,
            "average_score": 0,
            "high_risk": 0,
            "medium_risk": 0,
            "low_risk": 0,
            "recent_scan": None,
        }

    total_scans = len(entries)
    average_score = round(
        sum(entry.get("score", 0) for entry in entries) / total_scans,
        1,
    )
    high_risk = sum(1 for entry in entries if entry.get("risk_level") == "High")
    medium_risk = sum(1 for entry in entries if entry.get("risk_level") == "Medium")
    low_risk = sum(1 for entry in entries if entry.get("risk_level") == "Low")

    return {
        "total_scans": total_scans,
        "average_score": average_score,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk,
        "recent_scan": entries[0],
    }
