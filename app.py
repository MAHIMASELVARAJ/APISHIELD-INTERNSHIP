import csv
import json
import os
import threading
import uuid
import webbrowser
from io import BytesIO, StringIO

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from history_store import (
    append_scan_history,
    get_dashboard_stats,
    get_scan_by_id,
    get_user_scan_history,
)
from report import build_report

from scanner import scan_api
from user_store import (
    create_user,
    ensure_user_store,
    find_or_create_google_user,
    find_user_by_identifier,
    normalize_identifier_type,
    verify_password,
)


app = Flask(__name__)
load_dotenv()

APP_URL = "http://127.0.0.1:5000/login"
app.secret_key = os.environ.get(
    "API_SHIELD_SECRET_KEY", "apishield-dev-secret-key"
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
AUTH_FREE_ENDPOINTS = {
    "login",
    "register",
    "google_login",
    "google_authorize",
    "static",
    "favicon",
    "logout",
    "error_page",
}
REPORT_CACHE = {}

oauth = OAuth(app)


def auth_secret():
    """Return the pepper used for hashing stored login identifiers."""
    return os.environ.get("API_SHIELD_AUTH_PEPPER", app.secret_key)


def google_oauth_ready():
    return all(
        [
            os.environ.get("GOOGLE_CLIENT_ID"),
            os.environ.get("GOOGLE_CLIENT_SECRET"),
        ]
    )


if google_oauth_ready():
    oauth.register(
        name="google",
        client_id=os.environ["GOOGLE_CLIENT_ID"],
        client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        server_metadata_url=(
            "https://accounts.google.com/.well-known/openid-configuration"
        ),
        client_kwargs={"scope": "openid email profile"},
        api_base_url="https://openidconnect.googleapis.com/v1/",
    )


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
    return redirect(url_for("login"))

@app.route("/dashboard")
def dashboard():
    stats = get_dashboard_stats(session.get("identifier") or session.get("display_name"))
    return render_template(
        "dashboard.html",
        username=session.get("display_name"),
        total_scans=stats.get("total_scans", 0),
        average_score=stats.get("average_score", 0),
        high_risk=stats.get("high_risk", 0),
        medium_risk=stats.get("medium_risk", 0),
        low_risk=stats.get("low_risk", 0),
        recent_scan=stats.get("recent_scan"),
        score_history=stats.get("score_history", []),
        score_chart_points=stats.get("score_chart_points", ""),
    )

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()
        identifier_type = normalize_identifier_type(
            request.form.get("identifier_type", "")
        )
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not display_name:
            error = "Full name is required."
        elif password != confirm_password:
            error = "Passwords do not match."
        else:
            try:
                create_user(
                    display_name=display_name,
                    identifier_type=identifier_type,
                    identifier_value=identifier,
                    password=password,
                    pepper=auth_secret(),
                )
            except ValueError as exc:
                error = str(exc)
            else:
                session["authenticated"] = True
                session["display_name"] = display_name
                session["auth_provider"] = "local"
                session["identifier_type"] = identifier_type
                session["identifier"] = identifier
                return redirect(url_for("dashboard"))

    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        identifier_type = normalize_identifier_type(
            request.form.get("identifier_type", "")
        )
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        try:
            user = find_user_by_identifier(
                identifier_type=identifier_type,
                identifier_value=identifier,
                pepper=auth_secret(),
            )
        except ValueError as exc:
            error = str(exc)
        else:
            if user and verify_password(user, password):
                session["authenticated"] = True
                session["display_name"] = user["display_name"]
                session["auth_provider"] = "local"
                session["identifier_type"] = user["identifier_type"]
                session["identifier"] = identifier
                return redirect(url_for("dashboard"))

            error = "Invalid login details."

    return render_template(
        "login.html",
        error=error,
        google_login_enabled=google_oauth_ready(),
    )


@app.route("/google-login")
def google_login():
    if not google_oauth_ready():
        return render_template(
            "login.html",
            error="Google sign-in is not configured for this deployment. Use local login or add OAuth credentials to enable Google login.",
            google_login_enabled=False,
        )

    redirect_uri = os.environ.get(
        "GOOGLE_REDIRECT_URI", url_for("google_authorize", _external=True)
    )
    return oauth.google.authorize_redirect(redirect_uri)


@app.route("/google-authorize")
def google_authorize():
    if not google_oauth_ready():
        return redirect(url_for("login"))

    try:
        oauth.google.authorize_access_token()
        userinfo = oauth.google.get("userinfo").json()
    except Exception:
        return render_template(
            "login.html",
            error="Google sign-in failed. Check your OAuth credentials and redirect URI.",
            google_login_enabled=True,
        )

    email = userinfo.get("email")
    google_sub = userinfo.get("sub")
    display_name = userinfo.get("name") or email.split("@", 1)[0]

    if not email or not google_sub:
        return render_template(
            "login.html",
            error="Google account data was incomplete.",
            google_login_enabled=True,
        )

    user = find_or_create_google_user(
        display_name=display_name,
        email=email,
        google_sub=google_sub,
        pepper=auth_secret(),
    )

    session["authenticated"] = True
    session["display_name"] = user["display_name"]
    session["auth_provider"] = "google"
    session["identifier_type"] = "email"
    session["identifier"] = email
    return redirect(url_for("dashboard"))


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


def resolve_report(req):
    """Resolve report payload from scan_id, session cache, history, or target URL."""
    scan_id = req.form.get("scan_id") or req.args.get("scan_id")
    if scan_id:
        report = get_scan_by_id(scan_id)
        if report:
            return report

    report_token = session.get("report_token")
    if report_token and report_token in REPORT_CACHE:
        return REPORT_CACHE[report_token]

    api_url = (req.form.get("api_url") or req.args.get("api_url") or "").strip()
    if api_url:
        scan_result = scan_api(api_url)
        report = build_report(scan_result)
        report["error"] = scan_result.get("error")
        return report

    user_key = session.get("identifier") or session.get("display_name")
    if user_key:
        history = get_user_scan_history(user_key)
        if history:
            return history[0]

    return None


@app.route("/scan", methods=["POST"])
def scan():
    api_url = request.form.get("api_url", "").strip()
    auth_header = request.form.get("auth_header", "").strip()
    http_method = request.form.get("http_method", "GET").strip()

    custom_headers = {}
    if auth_header:
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            custom_headers[k.strip()] = v.strip()
        else:
            custom_headers["Authorization"] = auth_header

    scan_result = scan_api(api_url, custom_headers=custom_headers, http_method=http_method)
    report = build_report(scan_result)
    report["error"] = scan_result.get("error")
    report_token = uuid.uuid4().hex
    REPORT_CACHE[report_token] = report
    session["report_token"] = report_token
    session["last_scan_id"] = report.get("scan_id")
    append_scan_history(session, report)
    return render_template("result.html", report=report)



@app.route("/export-report", methods=["GET", "POST"])
def export_report():
    report = resolve_report(request)
    if not report:
        return redirect(url_for("dashboard"))

    lines = [
        "APIShield Educational API Security Assessment Report",
        f"Scan ID: {report.get('scan_id', 'N/A')}",
        f"API URL: {report.get('api_url')}",
        f"Date: {report.get('date')}",
        f"Status Code: {report.get('status_code') if report.get('status_code') is not None else 'N/A'}",
        f"Response Time: {report.get('response_time') if report.get('response_time') is not None else 'N/A'} seconds",
        f"JSON Response: {'Yes' if report.get('is_json') else 'No'}",
        f"Reachable: {'Yes' if report.get('reachable') else 'No'}",
        f"Server Information: {report.get('server_header') or 'Not exposed'}",
        f"Allowed Methods: {report.get('allow_methods') or 'Not reported'}",
        f"CORS Origin: {report.get('cors_origin') or 'Not reported'}",
        f"CORS Credentials: {report.get('cors_credentials') or 'Not reported'}",
        "Set-Cookie Headers: "
        + (
            ", ".join(report.get("set_cookie_headers", []))
            if report.get("set_cookie_headers")
            else "Not reported"
        ),
        f"Rate Limit: {report.get('rate_limit_limit') or 'Not reported'}",
        f"Rate Limit Remaining: {report.get('rate_limit_remaining') or 'Not reported'}",
        f"Retry-After: {report.get('rate_limit_retry_after') or 'Not reported'}",
        f"Security Score: {report.get('score') if not report.get('error') else 'N/A'}",
        f"Risk Level: {report.get('risk_level') if not report.get('error') else 'N/A'}",
        "",
        "Findings:",
    ]

    if report.get("findings"):
        for finding in report["findings"]:
            lines.extend(
                [
                    f"- {finding['title']} [{finding['severity']}] ({finding.get('owasp_category', '')})",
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
    filename = f"apishield_report_{report.get('scan_id', 'export')}.txt"

    return Response(
        report_text,
        mimetype="text/plain",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@app.route("/export-pdf", methods=["GET", "POST"])
def export_pdf():
    report = resolve_report(request)
    if not report:
        return redirect(url_for("dashboard"))

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("APIShield Educational Report", styles["Title"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"Scan ID: {report.get('scan_id', 'N/A')}", styles["BodyText"]))
    story.append(Paragraph(f"API URL: {report.get('api_url')}", styles["BodyText"]))
    story.append(Paragraph(f"Date: {report.get('date')}", styles["BodyText"]))
    story.append(Paragraph(f"Status Code: {report.get('status_code') if report.get('status_code') is not None else 'N/A'}", styles["BodyText"]))
    story.append(Paragraph(f"HTTPS: {'Yes' if report.get('api_url', '').startswith('https') else 'No'}", styles["BodyText"]))
    story.append(Paragraph(f"Security Score: {report.get('score')}", styles["BodyText"]))
    story.append(Paragraph(f"Risk Level: {report.get('risk_level')}", styles["BodyText"]))
    story.append(Spacer(1, 12))

    findings = report.get("findings", [])
    if findings:
        story.append(Paragraph("Findings", styles["Heading2"]))
        for finding in findings:
            story.append(Paragraph(f"- {finding.get('title')} [{finding.get('severity')}] - {finding.get('owasp_category', '')}", styles["BodyText"]))
            story.append(Paragraph(f"Explanation: {finding.get('explanation')}", styles["BodyText"]))
            story.append(Paragraph(f"Recommendation: {finding.get('recommendation')}", styles["BodyText"]))
            story.append(Spacer(1, 6))
    else:
        story.append(Paragraph("No major findings detected.", styles["BodyText"]))

    doc.build(story)
    buffer.seek(0)
    filename = f"apishield_report_{report.get('scan_id', 'export')}.pdf"
    return Response(
        buffer.getvalue(),
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/export-csv", methods=["GET", "POST"])
def export_csv():
    report = resolve_report(request)
    if not report:
        return redirect(url_for("dashboard"))

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["Scan ID", "API URL", "Date", "Status Code", "Score", "Risk Level", "Finding", "Severity", "OWASP Category"])

    for finding in report.get("findings", []):
        writer.writerow([
            report.get("scan_id"),
            report.get("api_url"),
            report.get("date"),
            report.get("status_code"),
            report.get("score"),
            report.get("risk_level"),
            finding.get("title"),
            finding.get("severity"),
            finding.get("owasp_category", ""),
        ])

    response_text = output.getvalue()
    filename = f"apishield_report_{report.get('scan_id', 'export')}.csv"
    return Response(
        response_text,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/export-json", methods=["GET", "POST"])
def export_json():
    report = resolve_report(request)
    if not report:
        return redirect(url_for("dashboard"))

    json_data = json.dumps(report, indent=2)
    filename = f"apishield_report_{report.get('scan_id', 'export')}.json"

    return Response(
        json_data,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/export-html", methods=["GET", "POST"])
def export_html():
    report = resolve_report(request)
    if not report:
        return redirect(url_for("dashboard"))

    html_content = render_template("result.html", report=report)
    filename = f"apishield_report_{report.get('scan_id', 'export')}.html"

    return Response(
        html_content,
        mimetype="text/html",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )



@app.route("/compare", methods=["GET", "POST"])
def compare_scans():
    scan_id_1 = request.form.get("scan_id_1") or request.args.get("scan_id_1")
    scan_id_2 = request.form.get("scan_id_2") or request.args.get("scan_id_2")

    scan1 = get_scan_by_id(scan_id_1) if scan_id_1 else None
    scan2 = get_scan_by_id(scan_id_2) if scan_id_2 else None

    user_key = session.get("identifier") or session.get("display_name")
    history = get_user_scan_history(user_key)

    return render_template(
        "compare.html",
        scan1=scan1,
        scan2=scan2,
        history=history,
    )


@app.route("/history")
def history_page():
    entries = get_user_scan_history(session.get("identifier") or session.get("display_name"))
    return render_template("history.html", entries=entries)


@app.route("/learning")
def learning_page():
    return render_template("learning.html")


@app.route("/about")
def about_page():
    return render_template("about.html")


@app.route("/profile")
def profile_page():
    stats = get_dashboard_stats(session.get("identifier") or session.get("display_name"))
    return render_template(
        "profile.html",
        username=session.get("display_name"),
        auth_provider=session.get("auth_provider", "local"),
        identifier=session.get("identifier"),
        stats=stats,
    )


@app.route("/topic/<topic_name>")
def topic_page(topic_name):
    topics = {
        "api": {
            "title": "What is an API?",
            "concept": "An API is a contract that lets software systems communicate with each other.",
            "importance": "APIs power mobile apps, websites, and cloud services, so securing them is essential.",
            "example": "A weather app uses an API to fetch forecast data from a server.",
            "recommendation": "Document your endpoints clearly and apply least-privilege access controls.",
        },
        "rest": {
            "title": "REST API",
            "concept": "REST uses standard HTTP methods and stateless requests to exchange resources.",
            "importance": "REST APIs are widely used because they are simple and scalable.",
            "example": "GET /users retrieves user records while POST /users creates a new one.",
            "recommendation": "Use clear resource naming and consistent status codes.",
        },
        "http-methods": {
            "title": "HTTP Methods",
            "concept": "HTTP methods describe what action a client wants to perform.",
            "importance": "Methods such as GET, POST, PUT, and DELETE must be used carefully.",
            "example": "GET reads data, while DELETE removes it.",
            "recommendation": "Restrict dangerous methods and validate permissions on each endpoint.",
        },
        "https": {
            "title": "HTTPS",
            "concept": "HTTPS encrypts traffic between clients and servers.",
            "importance": "It protects sensitive data from interception and tampering.",
            "example": "A login request over HTTPS keeps credentials private.",
            "recommendation": "Redirect HTTP to HTTPS and use modern TLS settings.",
        },
        "authentication": {
            "title": "Authentication",
            "concept": "Authentication proves who the client is.",
            "importance": "It prevents unauthorized users from accessing protected resources.",
            "example": "A bearer token in the Authorization header identifies the caller.",
            "recommendation": "Use strong tokens and rotate secrets regularly.",
        },
        "authorization": {
            "title": "Authorization",
            "concept": "Authorization decides what an authenticated user can do.",
            "importance": "Even trusted users should only access the resources they need.",
            "example": "An admin can view all accounts while a normal user can only view their own profile.",
            "recommendation": "Apply role-based access controls and enforce server-side checks.",
        },
        "jwt": {
            "title": "JWT",
            "concept": "JWT is a compact token format that carries claims for stateless authentication.",
            "importance": "JWTs simplify session handling but must be validated carefully.",
            "example": "A JWT contains an identity claim and an expiration time.",
            "recommendation": "Verify signatures, use short expiry values, and avoid storing sensitive data in tokens.",
        },
        "oauth": {
            "title": "OAuth",
            "concept": "OAuth lets users authorize third-party apps without sharing their credentials.",
            "importance": "It is common for sign-in flows and delegated access.",
            "example": "A user logs in through Google and grants a mobile app access to a profile.",
            "recommendation": "Use the authorization code flow and validate redirect URIs carefully.",
        },
        "security-headers": {
            "title": "Security Headers",
            "concept": "Security headers instruct browsers to apply protective behavior.",
            "importance": "They help reduce risks such as clickjacking, MIME sniffing, and injection attacks.",
            "example": "Content-Security-Policy limits which scripts can run on a page.",
            "recommendation": "Add CSP, HSTS, X-Frame-Options, and X-Content-Type-Options where relevant.",
        },
        "owasp": {
            "title": "OWASP API Security Top 10",
            "concept": "OWASP highlights common API security weaknesses that developers should understand.",
            "importance": "It provides a practical checklist for secure API design.",
            "example": "Broken object level authorization and unrestricted resource consumption are common issues.",
            "recommendation": "Review the OWASP API Top 10 regularly and test your APIs against it.",
        },
    }
    topic = topics.get(topic_name)
    if not topic:
        abort(404)
    return render_template("topic.html", topic=topic)


@app.errorhandler(400)
def handle_bad_request(error):
    return render_template("error.html", error_message="The request could not be processed."), 400


@app.errorhandler(404)
def handle_not_found(error):
    return render_template("error.html", error_message="The page you requested does not exist."), 404


@app.errorhandler(500)
def handle_server_error(error):
    return render_template("error.html", error_message="The server encountered an unexpected problem while processing your request."), 500


@app.route("/error")
def error_page():
    return render_template("error.html", error_message="An error occurred while performing the scan.")


@app.route("/finding/<int:finding_index>")
def finding_detail(finding_index):
    report = resolve_report(request)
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
    ensure_user_store()
    start_browser()
    app.run(debug=True, use_reloader=False)
