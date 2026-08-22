# APIShield - Universal Educational API Security Platform

**APIShield** is an educational, production-ready web application built with **Python Flask**, **Bootstrap 5**, and **Requests** that enables students, developers, and security enthusiasts to perform safe, comprehensive API security assessments.

The platform automatically classifies API archetypes (REST JSON/XML, GraphQL, SOAP/WSDL, Authenticated Endpoints, Web Applications), evaluates security headers, CORS policies, cookie flags, rate-limiting, and SSL/TLS certificates, and provides beginner-friendly explanations, framework fix code snippets, OWASP API Security Top 10 mappings, side-by-side scan comparisons, and multi-format report exports.

---

## 🎯 Abstract & Objectives

- **Educational Assessment**: Provide a hands-on learning tool to evaluate real-world API security configurations safely.
- **OWASP Top 10 Alignment**: Bridge theoretical cybersecurity concepts with practical vulnerability identification (OWASP API Security Top 10).
- **Multi-Framework Remediation**: Teach secure coding practices by providing copy-pasteable code fixes in Flask, Express.js, Django, and FastAPI.
- **Academic & College Project Ready**: Complete workflow with user authentication, dashboard analytics, scan history, comparison tools, learning quizzes, and multi-format export reporting.

---

## 🚀 Key Features & Capabilities

- **Universal Multi-Protocol Scanner**: Concurrently probes REST APIs, GraphQL endpoints, SOAP/WSDL services, protected endpoints, and web applications.
- **Concurrent Probe Engine**: Utilizes Python `ThreadPoolExecutor` to run GET/POST probes, OPTIONS queries, GraphQL introspection tests, WSDL checks, OpenAPI path discovery, and TLS certificate inspection in parallel (<300ms execution).
- **OpenAPI & Endpoint Discovery**: Concurrently checks common API documentation schemas (`/swagger.json`, `/openapi.json`, `/v2/api-docs`, `/api-docs`) and health endpoints (`/health`, `/status`, `/docs`).
- **Response Stack Trace Leak Inspector**: Detects raw internal unhandled exception dumps (Python tracebacks, Java Spring stack traces, SQL error signatures) in response bodies (`API8:2023 Security Misconfiguration`).
- **SSL/TLS Certificate Inspection**: Evaluates TLS protocol versions, certificate issuer, and remaining expiration days for `https://` URLs.
- **Framework Code Remediation Snippets**: Interactive tabbed code fix examples (Flask, Express.js, Django, FastAPI) on finding detail pages.
- **Side-by-Side Scan Comparison**: Select any two historical scans to compare security scores, risk levels, and vulnerability metrics with instant auto-submitting dropdowns.
- **History Search & Risk Filtering**: Client-side URL search and risk level filter (High, Medium, Low) for fast record navigation.
- **Interactive API Security Quiz**: 5-question interactive quiz in the Learning Center with instant score calculation and feedback.
- **Multi-Format Export Options**: Export non-volatile scan reports in PDF, CSV, Plain Text (`.txt`), JSON, and standalone HTML formats.
- **Local & Google OAuth Authentication**: Dual login options supporting local accounts (HMAC-SHA256 peppered hashing) and optional Google OAuth sign-in.

---

## 🔄 Application Workflow

```text
1. Authentication Phase
   User Registers / Logs in → Local Database (users.json) or Google OAuth 2.0.

2. Input & Advanced Scan Configuration
   User inputs target API URL + Optional Custom Auth Header (Bearer token/API key) + Probe Method.

3. Concurrent Scanning Phase (scanner.py)
   ├── Main GET/POST Probe Execution
   ├── OPTIONS HTTP Method & CORS Query
   ├── GraphQL Introspection Probe ({"query": "{ __schema... }"})
   ├── SOAP / WSDL Probe (&wsdl query)
   ├── OpenAPI & Endpoint Discovery (/swagger.json, /openapi.json, /health, /docs)
   └── SSL/TLS Certificate Inspection (Port 443 socket wrap)

4. Security Analysis & Scoring Phase (analyzer.py)
   ├── Case-Insensitive Security Header Checks (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)
   ├── Authentication Challenge Detection (401/403 or WWW-Authenticate)
   ├── Server Information Banner Leaks (Server, X-Powered-By)
   ├── Permissive CORS & Credentials Wildcards
   ├── Cookie Security Flags (Secure, HttpOnly, SameSite)
   ├── Rate Limiting Signal Detection (X-RateLimit, Retry-After, 429)
   ├── Response Stack Trace & Exception Leak Inspection
   ├── API Archetype Classification (GraphQL, SOAP, REST JSON/XML, Protected, HTML)
   └── OWASP Top 10 Category Mapping + Framework Remediation Snippets

5. Report Building & Analytics (report.py & history_store.py)
   ├── Generates unique scan_id token (12-char UUID)
   ├── Computes dashboard KPIs (Total Scans, Average Score, Risk Breakdown)
   └── Plots Score Trend Chart SVG

6. Review, Comparison & Exporting
   User reviews findings, compares scans side-by-side, takes quiz, or exports report (PDF, CSV, TXT, JSON, HTML).
```

---

## 📂 Project Directory Structure

```text
APISHIELD/
├── app.py                  # Main Flask application, routing & report export endpoints
├── analyzer.py             # Security rule engine, OWASP Top 10 mapper & stack trace inspector
├── scanner.py              # Concurrent multi-protocol scanner, OpenAPI prober & TLS inspector
├── report.py               # Report payload builder & UUID token generator
├── history_store.py        # History persistence, legacy scan_id backfilling & dashboard analytics
├── user_store.py           # User authentication store & HMAC-SHA256 password hashing
├── requirements.txt        # Python package dependencies
├── .env.example            # Environment configuration template
├── .gitignore              # Git ignore rules for clean repository state
├── README.md               # Complete project documentation
├── templates/              # Jinja2 HTML templates
│   ├── about.html          # About page & system architecture overview
│   ├── compare.html        # Side-by-side scan comparison tool
│   ├── dashboard.html      # User dashboard & universal scan form
│   ├── error.html          # Custom error page handler
│   ├── finding.html        # Detailed finding view with framework remediation code tabs
│   ├── history.html        # Scan history with search & risk filter
│   ├── learning.html       # Learning center & 5-question interactive security quiz
│   ├── login.html          # User login page (Local + Google OAuth)
│   ├── profile.html        # User profile & scan stats card
│   ├── register.html       # User registration page
│   ├── result.html         # Scan results, archetype badge & summary
│   └── topic.html          # Security topic detail view
├── static/
│   └── style.css           # Custom UI styling & responsive design rules
├── docs/                   # Documentation resources
│   ├── google-oauth-setup.md
│   └── project-summary.md
├── screenshots/            # Project UI screenshots directory
└── tests/                  # Automated unit test suite
    ├── test_apishield_core.py
    └── test_google_login.py
```

---

## 🛠️ Installation & Setup

1. **Clone the repository**:
   ```bash
   git clone https://github.com/your-username/APISHIELD.git
   cd APISHIELD
   ```

2. **Create a virtual environment & install dependencies**:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Configure Environment Variables**:
   Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```

4. **Run the Application**:
   ```bash
   python app.py
   ```

5. **Open Browser**:
   Navigate to `http://127.0.0.1:5000/login`.

---

## 🧪 Running Unit Tests

Run the full automated test suite using standard Python `unittest`:

```bash
python -m unittest discover tests
```

Expected Output:
```text
.......
----------------------------------------------------------------------
Ran 7 tests in 0.627s

OK
```

---

## 🛡️ Educational Disclaimer

APIShield performs safe, read-only HTTP requests for educational and security awareness purposes. Use it only on APIs you own or have explicit authorization to evaluate.
