import uuid
from datetime import datetime

from analyzer import analyze_scan


def build_report(scan_result):
    """Create the final report payload used by the result page."""
    analysis = analyze_scan(scan_result)

    return {
        "scan_id": uuid.uuid4().hex[:12],
        "api_url": scan_result.get("api_url"),
        "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status_code": scan_result.get("status_code"),
        "response_time": scan_result.get("response_time"),
        "is_json": scan_result.get("is_json"),
        "reachable": scan_result.get("reachable"),
        "server_header": analysis["server_header"],
        "allow_methods": analysis["allow_methods"],
        "cors_origin": scan_result.get("cors_origin"),
        "cors_credentials": scan_result.get("cors_credentials"),
        "set_cookie_headers": scan_result.get("set_cookie_headers"),
        "rate_limit_limit": analysis["rate_limit_limit"],
        "rate_limit_remaining": analysis["rate_limit_remaining"],
        "rate_limit_retry_after": analysis["rate_limit_retry_after"],
        "tls_info": analysis.get("tls_info"),
        "api_archetype": analysis.get("api_archetype", "REST API (JSON)"),
        "method_used": analysis.get("method_used", "GET"),
        "discovered_endpoints": analysis.get("discovered_endpoints", []),
        "score": analysis["score"],
        "risk_level": analysis["risk_level"],
        "findings": analysis["findings"],
    }


