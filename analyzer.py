from urllib.parse import urlparse


def _finding(title, explanation, impact, recommendation, severity, reference=""):
    return {
        "title": title,
        "explanation": explanation,
        "impact": impact,
        "recommendation": recommendation,
        "severity": severity,
        "reference": reference,
    }


def _cookie_flags(cookie_header):
    lower_header = cookie_header.lower()
    return {
        "secure": "secure" in lower_header,
        "httponly": "httponly" in lower_header,
        "samesite": "samesite" in lower_header,
    }


def analyze_scan(scan_result):
    """Convert raw scan data into educational security findings."""
    score = 100
    findings = []

    api_url = scan_result.get("api_url", "")
    parsed_url = urlparse(api_url)
    headers = scan_result.get("headers", {})

    if parsed_url.scheme != "https":
        score -= 20
        findings.append(
            _finding(
                "HTTPS Missing",
                "HTTPS encrypts data between the browser and the server.",
                "Without HTTPS, attackers may intercept traffic or tamper with data.",
                "Use HTTPS and redirect all HTTP traffic to HTTPS.",
                "High",
                "https://owasp.org/www-project-api-security/",
            )
        )

    www_authenticate = headers.get("WWW-Authenticate")
    status_code = scan_result.get("status_code")
    if status_code in (401, 403) or www_authenticate:
        auth_text = "The API appears to challenge requests for authentication."
        auth_impact = (
            "This suggests some access control is in place, which helps protect data."
        )
    else:
        score -= 25
        auth_text = "No obvious authentication challenge was detected."
        auth_impact = (
            "Sensitive endpoints may be accessible without any login or token checks."
        )
        findings.append(
            _finding(
                "Authentication Missing",
                auth_text,
                auth_impact,
                "Protect sensitive endpoints with API keys, tokens, or session checks.",
                "High",
                "https://owasp.org/www-project-api-security/",
            )
        )

    security_headers = {
        "Content-Security-Policy": "Missing CSP",
        "Strict-Transport-Security": "Missing HSTS",
        "X-Frame-Options": "Missing X-Frame-Options",
        "X-Content-Type-Options": "Missing X-Content-Type-Options",
    }

    header_recommendations = {
        "Content-Security-Policy": (
            "Enable CSP on the server to reduce the impact of injection attacks."
        ),
        "Strict-Transport-Security": (
            "Enable HSTS so browsers always prefer HTTPS for future requests."
        ),
        "X-Frame-Options": (
            "Set X-Frame-Options to reduce clickjacking risks in browser clients."
        ),
        "X-Content-Type-Options": (
            "Set X-Content-Type-Options to prevent MIME sniffing issues."
        ),
    }

    for header_name, title in security_headers.items():
        if header_name not in headers:
            score -= 10
            findings.append(
                _finding(
                    title,
                    f"{header_name} is a browser security header that adds protective behavior.",
                    "Missing headers can make browser-based clients more exposed to attacks.",
                    header_recommendations[header_name],
                    "Medium",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
                )
            )

    server_header = scan_result.get("server_header")
    if server_header:
        score -= 5
        findings.append(
            _finding(
                "Server Information Exposed",
                "The Server header reveals implementation details about the backend.",
                f"The server identifies itself as: {server_header}.",
                "Hide or minimize server banner information when possible.",
                "Low",
                "https://owasp.org/www-project-web-security-testing-guide/",
            )
        )

    cors_origin = scan_result.get("cors_origin")
    cors_credentials = scan_result.get("cors_credentials")
    if cors_origin == "*":
        score -= 10
        findings.append(
            _finding(
                "Permissive CORS Policy",
                "CORS controls which websites are allowed to read browser-based responses from this API.",
                "Using a wildcard origin can make the API easier to access from many websites, which may increase exposure in browser contexts.",
                "Restrict CORS to trusted origins instead of using a wildcard.",
                "Medium",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
            )
        )
    elif cors_origin:
        findings.append(
            _finding(
                "CORS Header Present",
                "The API explicitly tells browsers which origin is allowed to read the response.",
                f"The allowed origin is: {cors_origin}.",
                "Make sure only trusted front-end applications are listed here.",
                "Low",
            )
        )

    if cors_credentials and cors_credentials.lower() == "true" and cors_origin == "*":
        score -= 5
        findings.append(
            _finding(
                "CORS Credentials With Wildcard Origin",
                "Credentialed CORS requests may include cookies or authorization data.",
                "Combining credentials with a wildcard origin can create a risky browser access pattern.",
                "Use a specific trusted origin when credentials are required.",
                "High",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
            )
        )

    rate_limit_limit = scan_result.get("rate_limit_limit")
    rate_limit_remaining = scan_result.get("rate_limit_remaining")
    rate_limit_retry_after = scan_result.get("rate_limit_retry_after")
    rate_limit_detected = (
        status_code == 429
        or rate_limit_limit is not None
        or rate_limit_remaining is not None
        or rate_limit_retry_after is not None
    )

    if rate_limit_detected:
        finding_details = []
        if status_code == 429:
            finding_details.append("The API returned HTTP 429, which means requests were rate-limited.")
        if rate_limit_limit is not None:
            finding_details.append(f"Limit: {rate_limit_limit}")
        if rate_limit_remaining is not None:
            finding_details.append(f"Remaining: {rate_limit_remaining}")
        if rate_limit_retry_after is not None:
            finding_details.append(f"Retry-After: {rate_limit_retry_after}")

        findings.append(
            _finding(
                "Rate Limiting Signal Detected",
                "Rate limiting helps prevent abuse by restricting how quickly clients can call an API.",
                "The API exposes headers or responses that suggest throttling is enabled.",
                "Document the limit values and use them to set safe client retry behavior.",
                "Low",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Retry-After",
            )
        )
        findings.append(
            _finding(
                "Rate Limit Details",
                "These values help students understand how the API controls request volume.",
                " | ".join(finding_details),
                "If you own the API, make sure the limit values match your intended usage policy.",
                "Low",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Retry-After",
            )
        )
    else:
        findings.append(
            _finding(
                "No Rate Limiting Signal Observed",
                "The scan did not observe common rate-limit headers or a 429 response.",
                "This does not prove rate limiting is absent, because the app only sends a small number of safe requests.",
                "Test the API documentation or observe real traffic policies if you need a stronger conclusion.",
                "Low",
            )
        )

    cookie_headers = scan_result.get("set_cookie_headers", [])
    if cookie_headers:
        cookie_has_secure = False
        cookie_has_httponly = False
        cookie_has_samesite = False

        for cookie_header in cookie_headers:
            flags = _cookie_flags(cookie_header)
            cookie_has_secure = cookie_has_secure or flags["secure"]
            cookie_has_httponly = cookie_has_httponly or flags["httponly"]
            cookie_has_samesite = cookie_has_samesite or flags["samesite"]

        if not cookie_has_secure:
            score -= 10
            findings.append(
                _finding(
                    "Cookie Missing Secure Flag",
                    "The Secure flag tells browsers to send a cookie only over HTTPS.",
                    "Without Secure, cookies may travel over plain HTTP and become easier to intercept.",
                    "Mark authentication cookies as Secure so they are only sent over HTTPS.",
                    "High",
                )
            )

        if not cookie_has_httponly:
            score -= 10
            findings.append(
                _finding(
                    "Cookie Missing HttpOnly Flag",
                    "HttpOnly blocks JavaScript from reading a cookie.",
                    "Without HttpOnly, client-side scripts can access cookie values if XSS occurs.",
                    "Mark sensitive cookies as HttpOnly to reduce script-based theft.",
                    "High",
                )
            )

        if not cookie_has_samesite:
            score -= 5
            findings.append(
                _finding(
                    "Cookie Missing SameSite Flag",
                    "SameSite helps control when browsers attach cookies to cross-site requests.",
                    "Missing SameSite can increase the risk of cross-site request abuse.",
                    "Set SameSite to Lax or Strict depending on the application flow.",
                    "Medium",
                )
            )
    else:
        findings.append(
            _finding(
                "No Cookies Observed",
                "The response did not include a Set-Cookie header.",
                "This is normal for many public APIs and means there were no cookies to evaluate.",
                "If the API uses session cookies, test an authenticated endpoint or login flow.",
                "Low",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
            )
        )

    if not scan_result.get("is_json"):
        score -= 10
        findings.append(
            _finding(
                "Response Not JSON",
                "JSON is the common format used by REST APIs.",
                "A non-JSON response may mean the endpoint is not an API or returned HTML/error text.",
                "Confirm the endpoint is correct and that the API returns JSON.",
                "Medium",
                "https://restfulapi.net/",
            )
        )

    if status_code and status_code >= 400:
        findings.append(
            _finding(
                "API Returned an Error Status",
                "HTTP error status codes tell us the request did not complete normally.",
                f"The API returned HTTP {status_code}, which often means the endpoint is missing, blocked, or failed internally.",
                "Check the endpoint path, server logs, and API configuration.",
                "Medium",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Status",
            )
        )

    score = max(score, 0)

    if score >= 90:
        risk_level = "Low"
    elif score >= 70:
        risk_level = "Medium"
    else:
        risk_level = "High"

    return {
        "score": score,
        "risk_level": risk_level,
        "findings": findings,
        "response_status": status_code,
        "response_time": scan_result.get("response_time"),
        "is_json": scan_result.get("is_json"),
        "reachable": scan_result.get("reachable"),
        "server_header": server_header,
        "allow_methods": scan_result.get("allow_methods"),
        "rate_limit_limit": rate_limit_limit,
        "rate_limit_remaining": rate_limit_remaining,
        "rate_limit_retry_after": rate_limit_retry_after,
    }
