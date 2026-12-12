
from flask import Flask, render_template, request, jsonify, send_from_directory
from main import scan_website

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()

    if not url:
        return jsonify({"error": "Please enter a website URL."}), 400

    if not url.startswith(("http://", "https://")):
        return jsonify({"error": "URL must start with http:// or https://"}), 400

    results = scan_website(url, output_dir="reports")

    summary = {
        "total_checks": len(results),
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": sum(1 for r in results if r["status"] == "FAIL"),
        "informational": sum(1 for r in results if r["status"] == "INFO"),
        "skipped": sum(1 for r in results if r["status"] == "SKIPPED")
    }

    return jsonify({
        "website": url,
        "summary": summary,
        "findings": results
    })
@app.route("/history")
def scan_history():
    import os
    import json
    from datetime import datetime
    history_dir = os.path.join("reports", "history")
    history = []

    if os.path.exists(history_dir):
        for filename in os.listdir(history_dir):
            if filename.endswith(".json"):
                file_path = os.path.join(history_dir, filename)

                with open(file_path, "r", encoding="utf-8") as file:
                    report = json.load(file)

                history.append({
                    "filename": filename,
                    "website": report.get("website", "Unknown"),
                    "scan_date": datetime.fromisoformat(report["scan_date"]).strftime("%d %B %Y, %I:%M %p") if report.get("scan_date") else "Unknown"
                })

    history.sort(key=lambda item: item["filename"], reverse=True)

    return render_template("history.html", history=history)
@app.route("/download/<filename>")
def download_report(filename):
    allowed_files = [
        "scan_report.html",
        "scan_report.pdf",
        "scan_report.json"
    ]

    if filename not in allowed_files:
        return jsonify({"error": "Invalid file."}), 404

    return send_from_directory(
        "reports",
        filename,
        as_attachment=True
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
