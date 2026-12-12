
import os
import json
from datetime import datetime


def generate_json_report(results, target_url, output_dir="reports"):

    os.makedirs(output_dir, exist_ok=True)

    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    info = sum(1 for r in results if r["status"] == "INFO")
    skipped = sum(1 for r in results if r["status"] == "SKIPPED")

    severity_count = {
        severity: sum(
            1 for r in results
            if r["severity"] == severity
            and r["status"] != "SKIPPED"
        )
        for severity in ["High", "Medium", "Low", "Info"]
    }

    report = {
        "website": target_url,
        "scan_date": datetime.now().astimezone().isoformat(),
        "summary": {
            "total_checks": len(results),
            "passed": passed,
            "failed": failed,
            "informational": info,
            "skipped": skipped
        },
        "severity_summary": severity_count,
        "findings": results
    }

    report_path = os.path.join(output_dir, "scan_report.json")

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nJSON report generated successfully!")
    print("Location:", report_path)
