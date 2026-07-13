# APIShield

APIShield is an educational web application built with Python Flask that helps students and beginners learn the basics of API security assessment. The system performs safe, read-only checks against a provided API URL and explains the findings in a beginner-friendly way.

## Abstract

This project demonstrates how a basic API security scanner can evaluate common security indicators such as HTTPS usage, authentication hints, missing security headers, cookie flags, CORS settings, and rate-limit signals. It is designed for academic use and college project evaluation.

## Objectives

- Teach the fundamentals of API security assessment
- Demonstrate how common API security checks work
- Provide an easy-to-use educational web interface
- Encourage safe and responsible learning practices

## Existing System

The project already included user registration, login, Google OAuth support, scanner logic, analysis logic, and result rendering. These modules were extended to create a more complete and professional application.

## Proposed System

The upgraded system adds:
- a dashboard with scan statistics
- saved scan history
- a learning center with topic-based content
- an about page and profile page
- improved result pages with severity details and references
- PDF report export
- better handling of common scan errors

## Workflow

1. The user registers or logs in.
2. The user enters an API URL.
3. The Flask app sends a safe HTTP request.
4. The response is analyzed for security indicators.
5. The result page displays the score, risk level, findings, and recommendations.
6. The user can view history, open learning topics, or export a report.

## Architecture Diagram

```text
Browser
  ↓
Flask App (app.py)
  ↓
scanner.py
  ↓
analyzer.py
  ↓
report.py
  ↓
Templates + Static Files
  ↓
Results / History / Reports
```

## Folder Structure

```text
APISHIELD/
├── app.py
├── analyzer.py
├── history_store.py
├── report.py
├── scanner.py
├── user_store.py
├── users.json
├── scan_history.json
├── requirements.txt
├── README.md
├── templates/
│   ├── about.html
│   ├── dashboard.html
│   ├── error.html
│   ├── finding.html
│   ├── history.html
│   ├── learning.html
│   ├── login.html
│   ├── profile.html
│   ├── register.html
│   ├── result.html
│   └── topic.html
├── static/
│   └── style.css
├── docs/
│   └── project-summary.md
└── screenshots/
```

## Technologies Used

- Python 3.11
- Flask
- Requests
- HTML5
- CSS3
- Bootstrap 5
- ReportLab
- JSON for local storage

## Modules

- Authentication module
- API scan module
- Analysis and scoring module
- Report generation module
- History tracking module
- Learning center module
- Profile and dashboard module

## Installation

1. Open the project folder.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Start the application:

```bash
python app.py
```

4. Open the browser at:

```text
http://127.0.0.1:5000/login
```

## Usage

- Register a new account or log in.
- Enter a REST API URL.
- Click Scan API.
- Review the score, findings, and recommendations.
- Open the learning center or history page for more context.

## Screenshots

Place screenshots inside the screenshots folder before final submission, for example:
- home-page.png
- scan-result.png
- export-report.png

## Future Scope

- Add more security checks
- Support authenticated API testing in a safe educational way
- Add charts and visual analysis
- Expand the learning content
- Improve report formats and export options

## Educational Note

APIShield is intended for learning and awareness only. Use it only on APIs you own or have permission to evaluate.
