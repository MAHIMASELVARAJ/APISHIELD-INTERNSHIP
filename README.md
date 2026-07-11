# APIShield

APIShield is an educational API security assessment platform built with Flask, Python, HTML, CSS, and Bootstrap 5.

It is designed for cybersecurity students and beginners to learn:

- REST APIs
- HTTP requests
- Flask web applications
- Basic API security checks
- Risk scoring and security reporting

## Project Overview

The user enters a REST API URL, and APIShield performs a beginner-friendly assessment. The tool does **not** attack or exploit APIs. It only sends safe read-only HTTP requests, checks common security indicators, and explains the results in simple language.

## Key Features

- Account registration with email or phone
- Login with email, phone, or Google OAuth
- Login page before scanning
- Manual REST API URL input
- API availability check
- Status code display
- Response time calculation
- JSON response validation
- HTTPS check
- Authentication check
- Security headers check
- Server information disclosure check
- CORS analysis
- Cookie security flag analysis
- Rate limiting hint detection
- Exportable text report
- Security score calculation
- Risk classification
- Beginner-friendly educational findings
- Recommendation-based report page
- Finding detail page opened in a new tab

## Technologies Used

- Python
- Flask
- requests
- HTML5
- CSS3
- Bootstrap 5

## Folder Structure

```text
APIShield/
|-- app.py
|-- user_store.py
|-- scanner.py
|-- analyzer.py
|-- report.py
|-- requirements.txt
|-- README.md
|-- .vscode/
|-- templates/
|   |-- index.html
|   |-- login.html
|   |-- register.html
|   |-- result.html
|   `-- finding.html
|-- static/
|   `-- style.css
`-- screenshots/
```

## How It Works

1. The user enters a REST API URL.
2. Flask receives the form submission.
3. `scanner.py` sends a safe HTTP GET request.
4. The response is checked for:
   - status code
   - response time
   - JSON format
   - headers
5. `analyzer.py` interprets the data and creates findings.
6. `report.py` builds the final report payload.
7. The result page displays the score, risk level, findings, and recommendations.
8. The user can export the assessment as a text report.

## Security Checks

- HTTPS enabled or not
- Authentication challenge detected or not
- Missing security headers:
  - Content-Security-Policy
  - Strict-Transport-Security
  - X-Frame-Options
  - X-Content-Type-Options
- Server banner disclosure
- JSON response validation
- HTTP methods exposure
- CORS policy hints
- Cookie security flags
- Rate limiting hints

## Risk Scoring

- HTTPS missing: -20
- Authentication missing: -25
- Missing CSP: -10
- Missing HSTS: -10
- Missing X-Frame-Options: -10
- Missing X-Content-Type-Options: -10
- Server information exposed: -5
- Response not JSON: -10
- Permissive CORS policy: -10
- Missing cookie security flags: -5 to -10
- No rate limiting signal observed: informational only

### Risk Levels

- 90-100: Low
- 70-89: Medium
- Below 70: High

## Installation

### 1. Open the project folder

```bash
cd APIShield
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the application

```bash
python app.py
```

### 4. Open in browser

```text
http://127.0.0.1:5000
```

The browser opens automatically when you run `app.py` from VS Code or from the terminal.

### 5. Login

Create an account first, then log in with your email or phone number and password. If Google OAuth credentials are configured, you can also use the `Continue with Google` button.
Local email and phone logins work out of the box. Google sign-in is optional and only appears when the OAuth credentials are set.

## Authentication and Security

- User accounts are stored in a local JSON file.
- Email or phone identifiers are stored as one-way HMAC hashes.
- Passwords are stored using Werkzeug password hashing.
- The display name is used only for the UI after login.
- Google login uses OAuth 2.0 / OpenID Connect and stores only hashed account identifiers locally.
- Session-based login is used after authentication.
- No plaintext passwords are written to disk.
- No browser-side JavaScript is required for authentication.
- For stronger confidentiality, set `API_SHIELD_SECRET_KEY` and `API_SHIELD_AUTH_PEPPER` as environment variables before running the app.
- To enable Google sign-in, set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI`.
- Use a redirect URI like `http://127.0.0.1:5000/google-authorize` in the Google Cloud Console and in your environment variable.

## Run in VS Code

1. Open the `APIShield` folder in VS Code.
2. Open `app.py`.
3. Select the configuration named `Run APIShield Flask App` from the Run and Debug panel.
4. Click the Run button or press `F5`.
5. The Flask server starts in the integrated terminal and the app is available at `http://127.0.0.1:5000`.

## Usage

### Manual Scan

1. Enter a REST API URL.
2. Click `Scan API`.
3. Review the security report.

### Findings Detail

1. Run a scan.
2. Open the `Findings` tab.
3. Click `View Details` on any finding.
4. The full explanation opens in a new browser tab.

### Export Report

1. Run a scan.
2. Click `Export Report`.
3. Save the generated `apishield_report.txt` file.

## Screenshots

Add these screenshots before final submission:

1. Home page with API input field
2. Login page
3. Scan result page
4. Finding detail page
5. Exported text report opened in Notepad

Save the images inside the `screenshots/` folder and use clear filenames such as:

- `home-page.png`
- `scan-result.png`
- `exported-report.png`

## Submission Checklist

- Project runs without errors
- `requirements.txt` is present
- All source files are organized correctly
- README includes installation and usage steps
- Screenshots are added
- Security checks are explained in simple language
- Exported report works
- Final Git commit history is clean

## Future Enhancements

- Add more security checks
- Export reports as PDF
- Save scan history in a database
- Add user login and saved assessments
- Support POST and custom headers testing
- Add safe scan presets for more APIs

## Educational Note

APIShield is for learning and awareness only. It should be used only on APIs you own or have permission to test.
