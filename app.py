import os
import threading
import uuid
import webbrowser

from authlib.integrations.flask_client import OAuth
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
    return render_template("index.html", username=session.get("display_name"))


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
                return redirect(url_for("index"))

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
                return redirect(url_for("index"))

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
            error="Google sign-in is not configured in this workspace.",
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
    return redirect(url_for("index"))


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
        + (
            ", ".join(report["set_cookie_headers"])
            if report["set_cookie_headers"]
            else "Not reported"
        ),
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
    ensure_user_store()
    start_browser()
    app.run(debug=True, use_reloader=False)
