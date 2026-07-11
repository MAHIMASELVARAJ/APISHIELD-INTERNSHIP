from flask import Flask, render_template, request

from report import build_report
from scanner import scan_api


app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    api_url = request.form.get("api_url", "").strip()
    scan_result = scan_api(api_url)
    report = build_report(scan_result)
    report["error"] = scan_result.get("error")
    return render_template("result.html", report=report)


if __name__ == "__main__":
    app.run(debug=True)
