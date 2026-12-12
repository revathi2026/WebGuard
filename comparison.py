
import json
import os
from datetime import datetime

def load_scan_report(file_path):
    """Load a JSON scan report."""
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def compare_scans(old_report_path, new_report_path):

    old_report = load_scan_report(old_report_path)
    new_report = load_scan_report(new_report_path)

    # Make sure both reports belong to the same website
    if old_report["website"] != new_report["website"]:
        print("Error: Cannot compare scans of different websites.")
        return

    old_findings = {
        item["name"]
        for item in old_report["findings"]
        if item["status"] == "FAIL"
    }

    new_findings = {
        item["name"]
        for item in new_report["findings"]
        if item["status"] == "FAIL"
    }

    resolved = old_findings - new_findings
    new_issues = new_findings - old_findings
    recurring = old_findings & new_findings
    comparison_report = {
        "website": new_report["website"],
        "comparison_date": datetime.now().astimezone().isoformat(),
        "old_scan": os.path.basename(old_report_path),
        "new_scan": os.path.basename(new_report_path),
        "summary": {
            "resolved": len(resolved),
            "new": len(new_issues),
            "recurring": len(recurring)
        },
        "resolved_findings": sorted(resolved),
        "new_findings": sorted(new_issues),
        "recurring_findings": sorted(recurring)
    }
        # Save comparison report
    output_dir = "reports/comparisons"
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    report_path = os.path.join(
        output_dir,
        f"comparison_{timestamp}.json"
    )

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(comparison_report, file, indent=4)

    print("\nComparison report saved successfully!")
    print("Location:", report_path)
    
    print("\n" + "=" * 45)
    print("WEBGUARD SCAN COMPARISON")
    print("=" * 45)

    print("\nWebsite:", new_report["website"])

    print("\nResolved Findings:", len(resolved))
    for finding in sorted(resolved):
        print("[FIXED]", finding)

    print("\nNew Findings:", len(new_issues))
    for finding in sorted(new_issues):
        print("[NEW]", finding)

    print("\nRecurring Findings:", len(recurring))
    for finding in sorted(recurring):
        print("[RECURRING]", finding)

    print("\nComparison completed!")
