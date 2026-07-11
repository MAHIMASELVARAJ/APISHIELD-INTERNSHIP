import os
import threading
import uuid
import webbrowser

from flask import Flask, abort, redirect, render_template, request, Response, session, url_for

from report import build_report
from scanner import scan_api


app = Flask(__name__)

APP_URL = "http://127.0.0.1:5000"
app.secret_key = os.environ.get("API_SHIELD_SECRET_KEY", "apishield-dev-secret-key")

DEMO_USERNAME = "student"
DEMO_PASSWORD = "apishield123"
AUTH_FREE_ENDPOINTS = {"login", "static", "favicon"}
REPORT_CACHE = {}


def is_authenticated():
    return session.get("authenticated") is True


@app.before_request
def require_login():
    if request.endpoint in AUTH_FREE_ENDPOINTS:
        return None

    if request.endpoint is None:
        return None

    if not is_authenticated():
        return redirect(url_for("login"))

    return None


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", username=session.get("username"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username == DEMO_USERNAME and password == DEMO_PASSWORD:
            session["authenticated"] = True
            session["username"] = username
            return redirect(url_for("index"))

        error = "Invalid username or password."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    report_token = session.pop("report_token", None)
    if report_token:
        REPORT_CACHE.pop(report_token, None)
    session.clear()
    return redirect(url_for("login"))


@app.route("/favicon.ico")
def favicon():
    return Response(status=204)


def open_browser():
    """Open the app in the default browser once the server is ready."""
    webbrowser.open_new(APP_URL)


def start_browser():
    """Avoid opening the browser twice when Flask reloads in debug mode."""
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        return

    threading.Timer(1.0, open_browser).start()


@app.route("/scan", methods=["POST"])
def scan():
    api_url = request.form.get("api_url", "").strip()
    scan_result = scan_api(api_url)
    report = build_report(scan_result)
    report["error"] = scan_result.get("error")
    report_token = uuid.uuid4().hex
    REPORT_CACHE[report_token] = report
    session["report_token"] = report_token
    return render_template("result.html", report=report)


@app.route("/export-report", methods=["POST"])
def export_report():
    api_url = request.form.get("api_url", "").strip()
    scan_result = scan_api(api_url)
    report = build_report(scan_result)
    report["error"] = scan_result.get("error")

    lines = [
        "APIShield Educational API Security Assessment Report",
        f"API URL: {report['api_url']}",
        f"Date: {report['date']}",
        f"Status Code: {report['status_code'] if report['status_code'] is not None else 'N/A'}",
        f"Response Time: {report['response_time'] if report['response_time'] is not None else 'N/A'} seconds",
        f"JSON Response: {'Yes' if report['is_json'] else 'No'}",
        f"Reachable: {'Yes' if report['reachable'] else 'No'}",
        f"Server Information: {report['server_header'] or 'Not exposed'}",
        f"Allowed Methods: {report['allow_methods'] or 'Not reported'}",
        f"CORS Origin: {report['cors_origin'] or 'Not reported'}",
        f"CORS Credentials: {report['cors_credentials'] or 'Not reported'}",
        "Set-Cookie Headers: "
        + (", ".join(report["set_cookie_headers"]) if report["set_cookie_headers"] else "Not reported"),
        f"Rate Limit: {report['rate_limit_limit'] or 'Not reported'}",
        f"Rate Limit Remaining: {report['rate_limit_remaining'] or 'Not reported'}",
        f"Retry-After: {report['rate_limit_retry_after'] or 'Not reported'}",
        f"Security Score: {report['score'] if not report['error'] else 'N/A'}",
        f"Risk Level: {report['risk_level'] if not report['error'] else 'N/A'}",
        "",
        "Findings:",
    ]

    if report.get("findings"):
        for finding in report["findings"]:
            lines.extend(
                [
                    f"- {finding['title']} [{finding['severity']}]",
                    f"  What is it? {finding['explanation']}",
                    f"  Why is it important? {finding['impact']}",
                    f"  Recommendation: {finding['recommendation']}",
                ]
            )
    else:
        lines.append("- No major security findings were detected.")

    if report.get("error"):
        lines.extend(["", f"Error: {report['error']}"])

    report_text = "\n".join(lines)
    filename = "apishield_report.txt"

    return Response(
        report_text,
        mimetype="text/plain",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@app.route("/finding/<int:finding_index>")
def finding_detail(finding_index):
    report_token = session.get("report_token")
    if not report_token:
        return redirect(url_for("index"))

    report = REPORT_CACHE.get(report_token)
    if not report:
        return redirect(url_for("index"))

    findings = report.get("findings", [])

    if finding_index < 0 or finding_index >= len(findings):
        abort(404)

    finding = findings[finding_index]
    return render_template(
        "finding.html",
        report=report,
        finding=finding,
        finding_index=finding_index,
        total_findings=len(findings),
    )


if __name__ == "__main__":
    start_browser()
    app.run(debug=True)
