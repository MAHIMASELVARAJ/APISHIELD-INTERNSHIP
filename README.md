# APIShield

APIShield is an educational API security assessment platform built with Flask, Python, HTML, CSS, and Bootstrap 5.

It is designed for cybersecurity students and beginners to learn:

- REST APIs
- HTTP requests
- Flask web applications
- Basic API security checks
- Risk scoring and security reporting

## Project Idea

The user enters a REST API URL, and APIShield performs a beginner-friendly assessment. The tool does **not** attack or exploit APIs. It only sends a basic HTTP request, checks common security indicators, and explains the results in simple language.

## Features

- API URL input form
- API availability check
- Status code display
- Response time calculation
- JSON response validation
- HTTPS check
- Authentication check
- Security headers check
- Server information disclosure check
- HTTP methods inspection
- Security score calculation
- Risk classification
- Beginner-friendly educational findings
- Recommendation-based report page

## Technologies Used

- Python
- Flask
- requests
- HTML5
- CSS3
- Bootstrap 5

## Project Structure

```text
APIShield/
|-- app.py
|-- scanner.py
|-- analyzer.py
|-- report.py
|-- requirements.txt
|-- README.md
|-- templates/
|   |-- index.html
|   `-- result.html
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

## Risk Scoring

- HTTPS missing: -20
- Authentication missing: -25
- Missing CSP: -10
- Missing HSTS: -10
- Missing X-Frame-Options: -10
- Missing X-Content-Type-Options: -10
- Server information exposed: -5
- Response not JSON: -10

### Risk Levels

- 90-100: Low
- 70-89: Medium
- Below 70: High

## Installation

### 1. Clone or copy the project

```bash
cd APIShield
```

### 2. Create and activate a virtual environment

```bash
python -m venv venv
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the application

```bash
python app.py
```

### 5. Open in browser

```text
http://127.0.0.1:5000
```

## Screenshots

Add screenshots of:

- Home page
- Scan result page
- Example assessment report

Store them in the `screenshots/` folder and reference them here in your final submission.

## Future Enhancements

- Add more security checks
- Export reports as PDF
- Save scan history in a database
- Add user login and saved assessments
- Support POST and custom headers testing
- Add safe rate limiting and scan presets

## Educational Note

APIShield is for learning and awareness only. It should be used only on APIs you own or have permission to test.
