from urllib.parse import urlparse


def _finding(
    title,
    explanation,
    impact,
    recommendation,
    severity,
    reference="",
    owasp_category="",
    remediation_code=None,
):
    return {
        "title": title,
        "explanation": explanation,
        "impact": impact,
        "recommendation": recommendation,
        "severity": severity,
        "reference": reference,
        "owasp_category": owasp_category or "API7:2023 Security Misconfiguration",
        "remediation_code": remediation_code or {},
    }


def _cookie_flags(cookie_header):
    lower_header = cookie_header.lower()
    return {
        "secure": "secure" in lower_header,
        "httponly": "httponly" in lower_header,
        "samesite": "samesite" in lower_header,
    }


def _get_header(headers, target_name):
    if not headers:
        return None
    target = target_name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def analyze_scan(scan_result):
    """Convert raw scan data into educational security findings."""
    score = 100
    findings = []

    api_url = scan_result.get("api_url", "")
    parsed_url = urlparse(api_url)
    headers = scan_result.get("headers", {})

    if scan_result.get("is_local_host"):
        findings.append(
            _finding(
                "Local Host / Internal Address Scanned",
                "The target URL resolves to a local loopback or private IP network address.",
                "Scanning internal addresses can be useful for dev testing, but exposing internal APIs publicly increases Server-Side Request Forgery (SSRF) risk.",
                "Ensure administrative endpoints on local interfaces are never exposed to public internet traffic.",
                "Low",
                "https://owasp.org/www-project-api-security/",
                owasp_category="API7:2023 Server Side Request Forgery",
                remediation_code={
                    "Flask": "# Bind Flask app strictly to localhost during development\nif __name__ == '__main__':\n    app.run(host='127.0.0.1', port=5000)",
                    "Express": "// Restrict listening address in Node.js\napp.listen(3000, '127.0.0.1', () => console.log('Server running local only'));",
                },
            )
        )

    tls_info = scan_result.get("tls_info")
    if tls_info and tls_info.get("valid"):
        days_left = tls_info.get("days_remaining")
        if days_left is not None and days_left < 30:
            score -= 10
            findings.append(
                _finding(
                    "SSL/TLS Certificate Expiring Soon",
                    f"The TLS certificate for this API will expire in {days_left} days.",
                    "An expired certificate causes browsers and API clients to reject connections.",
                    "Renew the SSL/TLS certificate before it expires using automated tools like Let's Encrypt / Certbot.",
                    "Medium",
                    "https://letsencrypt.org/",
                    owasp_category="API7:2023 Security Misconfiguration",
                    remediation_code={
                        "Certbot": "# Automated renewal with certbot\nsudo certbot renew --dry-run"
                    },
                )
            )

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
                owasp_category="API2:2023 Broken Authentication",
                remediation_code={
                    "Flask": "from flask_talisman import Talisman\nTalisman(app, force_https=True)",
                    "Express": "app.use((req, res, next) => {\n  if (!req.secure) return res.redirect(`https://${req.headers.host}${req.url}`);\n  next();\n});",
                    "Django": "# settings.py\nSECURE_SSL_REDIRECT = True\nSESSION_COOKIE_SECURE = True",
                    "FastAPI": "# Use HTTPS redirect middleware in FastAPI\nfrom fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware\napp.add_middleware(HTTPSRedirectMiddleware)",
                },
            )
        )

    www_authenticate = _get_header(headers, "WWW-Authenticate")
    status_code = scan_result.get("status_code")
    if status_code in (401, 403) or www_authenticate:
        pass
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
                owasp_category="API2:2023 Broken Authentication",
                remediation_code={
                    "Flask": "@app.route('/api/data')\n@login_required\ndef get_data():\n    return jsonify({'data': 'protected'})",
                    "Express": "const authMiddleware = (req, res, next) => {\n  if (!req.headers.authorization) return res.status(401).json({ error: 'Unauthorized' });\n  next();\n};",
                    "FastAPI": "from fastapi import Depends, HTTPException, Security\nfrom fastapi.security import HTTPBearer\nsecurity = HTTPBearer()",
                },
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

    header_codes = {
        "Content-Security-Policy": {
            "Flask": "@app.after_request\ndef add_headers(response):\n    response.headers['Content-Security-Policy'] = \"default-src 'self'\"\n    return response",
            "Express": "const helmet = require('helmet');\napp.use(helmet.contentSecurityPolicy());",
        },
        "Strict-Transport-Security": {
            "Flask": "response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'",
            "Express": "app.use(helmet.hsts({ maxAge: 31536000 }));",
        },
        "X-Frame-Options": {
            "Flask": "response.headers['X-Frame-Options'] = 'DENY'",
            "Express": "app.use(helmet.frameguard({ action: 'deny' }));",
        },
        "X-Content-Type-Options": {
            "Flask": "response.headers['X-Content-Type-Options'] = 'nosniff'",
            "Express": "app.use(helmet.noSniff());",
        },
    }

    for header_name, title in security_headers.items():
        if _get_header(headers, header_name) is None:
            score -= 10
            findings.append(
                _finding(
                    title,
                    f"{header_name} is a browser security header that adds protective behavior.",
                    "Missing headers can make browser-based clients more exposed to attacks.",
                    header_recommendations[header_name],
                    "Medium",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
                    owasp_category="API7:2023 Security Misconfiguration",
                    remediation_code=header_codes.get(header_name, {}),
                )
            )

    server_header = scan_result.get("server_header") or _get_header(headers, "Server")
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
                owasp_category="API7:2023 Security Misconfiguration",
                remediation_code={
                    "Express": "app.disable('x-powered-by');",
                    "Nginx": "server_tokens off;",
                },
            )
        )

    cors_origin = scan_result.get("cors_origin") or _get_header(headers, "Access-Control-Allow-Origin")
    cors_credentials = scan_result.get("cors_credentials") or _get_header(headers, "Access-Control-Allow-Credentials")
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
                owasp_category="API7:2023 Security Misconfiguration",
                remediation_code={
                    "Flask": "from flask_cors import CORS\nCORS(app, origins=['https://trusteddomain.com'])",
                    "Express": "const cors = require('cors');\napp.use(cors({ origin: 'https://trusteddomain.com' }));",
                    "FastAPI": "from fastapi.middleware.cors import CORSMiddleware\napp.add_middleware(CORSMiddleware, allow_origins=['https://trusteddomain.com'])",
                },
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
                owasp_category="API7:2023 Security Misconfiguration",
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
                owasp_category="API7:2023 Security Misconfiguration",
            )
        )

    rate_limit_limit = scan_result.get("rate_limit_limit") or _get_header(headers, "X-RateLimit-Limit")
    rate_limit_remaining = scan_result.get("rate_limit_remaining") or _get_header(headers, "X-RateLimit-Remaining")
    rate_limit_retry_after = scan_result.get("rate_limit_retry_after") or _get_header(headers, "Retry-After")
    rate_limit_detected = (
        status_code == 429
        or rate_limit_limit is not None
        or rate_limit_remaining is not None
        or rate_limit_retry_after is not None
    )

    if rate_limit_detected:
        finding_details = []
        if status_code == 429:
            finding_details.append(
                "The API returned HTTP 429, which means requests were rate-limited."
            )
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
                owasp_category="API4:2023 Unrestricted Resource Consumption",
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
                owasp_category="API4:2023 Unrestricted Resource Consumption",
                remediation_code={
                    "Flask": "from flask_limiter import Limiter\nlimiter = Limiter(app, default_limits=['100 per hour'])",
                    "Express": "const rateLimit = require('express-rate-limit');\napp.use(rateLimit({ windowMs: 15*60*1000, max: 100 }));",
                },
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
                    owasp_category="API2:2023 Broken Authentication",
                    remediation_code={
                        "Flask": "app.config['SESSION_COOKIE_SECURE'] = True",
                        "Express": "res.cookie('session', token, { secure: true });",
                    },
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
                    owasp_category="API2:2023 Broken Authentication",
                    remediation_code={
                        "Flask": "app.config['SESSION_COOKIE_HTTPONLY'] = True",
                        "Express": "res.cookie('session', token, { httpOnly: true });",
                    },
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
                    owasp_category="API7:2023 Security Misconfiguration",
                    remediation_code={
                        "Flask": "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'",
                        "Express": "res.cookie('session', token, { sameSite: 'lax' });",
                    },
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
                owasp_category="API2:2023 Broken Authentication",
            )
        )

    graphql_info = scan_result.get("graphql_info") or {"is_graphql": False, "introspection_enabled": False}
    soap_info = scan_result.get("soap_info") or {"is_soap": False, "wsdl_found": False}
    content_type_val = (_get_header(headers, "Content-Type") or "").lower()

    if graphql_info.get("is_graphql"):
        api_archetype = "GraphQL API"
        if graphql_info.get("introspection_enabled"):
            score -= 10
            findings.append(
                _finding(
                    "GraphQL Introspection Enabled",
                    "GraphQL introspection allows clients to query the complete schema of the API.",
                    "Leaving introspection enabled on public production APIs reveals internal data types, queries, and mutations to potential attackers.",
                    "Disable GraphQL introspection in production environments.",
                    "Medium",
                    "https://owasp.org/www-project-api-security/",
                    owasp_category="API8:2023 Security Misconfiguration",
                    remediation_code={
                        "Apollo Server": "const server = new ApolloServer({ introspection: false });",
                        "GraphQL Express": "app.use('/graphql', graphqlHTTP({ schema, introspection: false }));",
                    },
                )
            )
        else:
            findings.append(
                _finding(
                    "GraphQL API Detected",
                    "The target endpoint responded to GraphQL query probes.",
                    "GraphQL APIs require query complexity analysis and depth limits to prevent resource exhaustion.",
                    "Enforce query depth limits and rate limiting on GraphQL endpoints.",
                    "Low",
                    owasp_category="API4:2023 Unrestricted Resource Consumption",
                )
            )
    elif soap_info.get("is_soap"):
        api_archetype = "SOAP / WSDL API"
        if soap_info.get("wsdl_found"):
            findings.append(
                _finding(
                    "SOAP WSDL Document Exposed",
                    "The API exposes a Web Services Description Language (WSDL) definition.",
                    "WSDL files provide a complete blueprint of all supported SOAP operations.",
                    "Ensure only authorized client applications can access WSDL service definitions.",
                    "Low",
                    owasp_category="API7:2023 Security Misconfiguration",
                )
            )
    elif status_code in (401, 403):
        api_archetype = "Protected API (Authenticated)"
    elif scan_result.get("is_json"):
        api_archetype = "REST API (JSON)"
    elif "xml" in content_type_val:
        api_archetype = "REST API (XML)"
    else:
        api_archetype = "Web Application (HTML)"

    if not scan_result.get("is_json") and api_archetype not in {"GraphQL API", "SOAP / WSDL API", "REST API (XML)"}:
        score -= 10
        findings.append(
            _finding(
                "Response Not JSON",
                "JSON is the common format used by REST APIs.",
                "A non-JSON response may mean the endpoint is not an API or returned HTML/error text.",
                "Confirm the endpoint is correct and that the API returns JSON.",
                "Medium",
                "https://restfulapi.net/",
                owasp_category="API8:2023 Security Misconfiguration",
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
                owasp_category="API8:2023 Security Misconfiguration",
            )
        )

    if not _get_header(headers, "Content-Type"):
        score -= 5
        findings.append(
            _finding(
                "Missing Content-Type Header",
                "The Content-Type header describes the format of the response body.",
                "Without it, clients may struggle to parse the response safely.",
                "Return a clear Content-Type such as application/json for JSON APIs.",
                "Medium",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Type",
                owasp_category="API7:2023 Security Misconfiguration",
            )
        )

    response_sample = scan_result.get("response_sample", "") or ""
    leak_signatures = [
        "traceback (most recent call last)",
        "exception in thread",
        "at org.springframework",
        "syntax error in sql statement",
        "unclosed quotation mark",
        "ora-00942",
        "fatal error:",
        "uncaught exception",
    ]

    for sig in leak_signatures:
        if sig in response_sample.lower():
            score -= 15
            findings.append(
                _finding(
                    "Unhandled Error / Sensitive Stack Trace Exposed",
                    "The API response body includes raw stack trace details or unhandled system error messages.",
                    "Exposing internal stack traces reveals file paths, frameworks, or database structures to attackers.",
                    "Catch all unhandled exceptions on the server and return generic JSON error messages in production.",
                    "High",
                    "https://owasp.org/www-project-api-security/",
                    owasp_category="API8:2023 Security Misconfiguration",
                    remediation_code={
                        "Flask": "@app.errorhandler(Exception)\ndef handle_error(e):\n    return jsonify({'error': 'An internal error occurred.'}), 500",
                        "Express": "app.use((err, req, res, next) => {\n  res.status(500).json({ error: 'Internal Server Error' });\n});",
                    },
                )
            )
            break

    discovered_endpoints = scan_result.get("discovered_endpoints", [])
    if discovered_endpoints:
        doc_paths = [e["path"] for e in discovered_endpoints if "swagger" in e["path"] or "openapi" in e["path"] or "docs" in e["path"]]
        if doc_paths:
            findings.append(
                _finding(
                    "Public API Documentation / Schema Discovered",
                    f"The scanner discovered accessible API documentation schemas at: {', '.join(doc_paths)}.",
                    "Public API schemas make it easy for developers to integrate, but also expose complete endpoint blueprints publicly.",
                    "Ensure public API endpoints use strong authentication and rate-limiting.",
                    "Low",
                    owasp_category="API8:2023 Security Misconfiguration",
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
        "tls_info": tls_info,
        "api_archetype": api_archetype,
        "method_used": scan_result.get("method_used", "GET"),
        "graphql_info": graphql_info,
        "soap_info": soap_info,
        "discovered_endpoints": discovered_endpoints,
    }



