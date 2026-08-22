import json
import uuid
from pathlib import Path

HISTORY_FILE = Path(__file__).with_name("scan_history.json")


def ensure_history_store():
    if not HISTORY_FILE.exists():
        HISTORY_FILE.write_text("[]", encoding="utf-8")


def load_history():
    ensure_history_store()
    entries = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    modified = False
    for entry in entries:
        if not entry.get("scan_id"):
            entry["scan_id"] = uuid.uuid4().hex[:12]
            modified = True
    if modified:
        save_history(entries)
    return entries



def save_history(entries):
    HISTORY_FILE.write_text(json.dumps(entries, indent=2), encoding="utf-8")


def append_scan_history(session_data, report):
    if not report or report.get("error"):
        return None

    scan_id = report.get("scan_id") or uuid.uuid4().hex[:12]
    report["scan_id"] = scan_id

    entry = {
        "scan_id": scan_id,
        "user_key": session_data.get("identifier") or session_data.get("display_name") or "anonymous",
        "display_name": session_data.get("display_name") or "Student",
        "auth_provider": session_data.get("auth_provider") or "local",
        "date": report.get("date"),
        "api_url": report.get("api_url"),
        "status_code": report.get("status_code"),
        "response_time": report.get("response_time"),
        "is_json": report.get("is_json"),
        "reachable": report.get("reachable"),
        "server_header": report.get("server_header"),
        "allow_methods": report.get("allow_methods"),
        "cors_origin": report.get("cors_origin"),
        "cors_credentials": report.get("cors_credentials"),
        "set_cookie_headers": report.get("set_cookie_headers", []),
        "rate_limit_limit": report.get("rate_limit_limit"),
        "rate_limit_remaining": report.get("rate_limit_remaining"),
        "rate_limit_retry_after": report.get("rate_limit_retry_after"),
        "tls_info": report.get("tls_info"),
        "score": report.get("score"),
        "risk_level": report.get("risk_level"),
        "findings": report.get("findings", []),
        "timestamp": report.get("date"),
    }

    entries = load_history()
    entries.append(entry)
    save_history(entries)
    return entry


def get_scan_by_id(scan_id):
    if not scan_id:
        return None
    entries = load_history()
    for entry in entries:
        if entry.get("scan_id") == scan_id:
            return entry
    return None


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
            "score_history": [],
            "score_chart_points": "",
        }

    total_scans = len(entries)
    average_score = round(
        sum(entry.get("score", 0) for entry in entries) / total_scans,
        1,
    )
    high_risk = sum(1 for entry in entries if entry.get("risk_level") == "High")
    medium_risk = sum(1 for entry in entries if entry.get("risk_level") == "Medium")
    low_risk = sum(1 for entry in entries if entry.get("risk_level") == "Low")
    score_history = []
    for index, entry in enumerate(entries[:8], start=1):
        score_value = entry.get("score", 0)
        score_date = entry.get("date") or ""
        label = score_date[:10] if score_date else f"Scan {index}"
        score_history.append({
            "score": int(score_value if score_value is not None else 0),
            "label": str(label),
        })

    max_score = max((item["score"] for item in score_history), default=100)
    max_score = max(max_score, 100)
    chart_width = 340
    chart_height = 170
    padding_left = 16
    padding_right = 12
    padding_top = 12
    padding_bottom = 24
    chart_area_width = chart_width - padding_left - padding_right
    chart_area_height = chart_height - padding_top - padding_bottom
    points = []

    for index, item in enumerate(score_history):
        x = padding_left + (chart_area_width * index / max(len(score_history) - 1, 1))
        y = chart_height - padding_bottom - (item["score"] / max_score) * chart_area_height
        points.append(f"{x:.1f},{y:.1f}")

    return {
        "total_scans": total_scans,
        "average_score": average_score,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk,
        "recent_scan": entries[0],
        "score_history": score_history,
        "score_chart_points": " ".join(points),
    }

