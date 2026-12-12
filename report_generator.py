
import os
import html
from datetime import datetime


def generate_html_report(results, target_url, output_dir="reports"):

    os.makedirs(output_dir, exist_ok=True)

    total = len(results)
    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    skipped = sum(
    1 for r in results if r["status"] == "SKIPPED"
)
    info = sum(1 for r in results if r["status"] == "INFO")
    severity_count = {
    "High": 0,
    "Medium": 0,
    "Low": 0,
    "Pass": 0,
    "Info": 0
}

    for result in results:
        severity = result["severity"]
        if severity in severity_count:
            severity_count[severity] += 1

    rows = ""

    for result in results:
        name = html.escape(str(result["name"]))
        status = html.escape(str(result["status"]))
        severity = html.escape(str(result["severity"]))
        recommendation = html.escape(
            str(result.get("recommendation", ""))
        )

        rows += f"""
        <tr>
            <td>{name}</td>
            <td>{status}</td>
            <td>{severity}</td>
            <td>{recommendation}</td>
        </tr>
        """

    safe_url = html.escape(target_url)
    scan_time = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    report = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>WebGuard Security Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                margin: 30px;
                background: #f4f6f9;
            }}
            h1 {{ color: #17365d; }}
            .summary {{
                background: white;
                padding: 20px;
                border-radius: 8px;
                margin-bottom: 20px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                background: white;
            }}
            th, td {{
                padding: 12px;
                border: 1px solid #ddd;
                text-align: left;
            }}
            th {{
                background: #17365d;
                color: white;
            }}
        </style>
    </head>
    <body>
        <h1>WebGuard Security Report</h1>

        <div class="summary">
            <p><b>Website:</b> {safe_url}</p>
            <p><b>Scan Date:</b> {scan_time}</p>
            <p><b>Total Checks:</b> {total}</p>
            <p><b>Passed:</b> {passed}</p>
            <p><b>Failed:</b> {failed}</p>
            <p><b>Informational:</b> {info}</p>
            <p><b>Skipped:</b> {skipped}</p>
            <h3>Severity Summary</h3>
            <p>High: {severity_count["High"]}</p>
            <p>Medium: {severity_count["Medium"]}</p>
            <p>Low: {severity_count["Low"]}</p>
            <p>Informational: {severity_count["Info"]}</p>
        </div>

        <h2>Detailed Findings</h2>

        <table>
            <tr>
                <th>Security Check</th>
                <th>Status</th>
                <th>Severity</th>
                <th>Recommendation</th>
            </tr>
            {rows}
        </table>
    </body>
    </html>
    """

    report_path = os.path.join(output_dir, "scan_report.html")

    with open(report_path, "w", encoding="utf-8") as file:
        file.write(report)

    print("\nHTML report generated successfully!")
    print("Location:", report_path)
