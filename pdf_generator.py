
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_pdf_report(results, target_url, output_dir="reports"):

    os.makedirs(output_dir, exist_ok=True)

    report_path = os.path.join(
    output_dir,
    "scan_report.pdf"
)

    passed = sum(
        1 for r in results if r["status"] == "PASS"
    )

    failed = sum(
        1 for r in results if r["status"] == "FAIL"
    )

    info = sum(
        1 for r in results if r["status"] == "INFO"
    )
    skipped = sum(
    1 for r in results if r["status"] == "SKIPPED"
)
    severity_count = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0
    }

    for result in results:
        severity = result["severity"]

        if severity in severity_count and result["status"] != "SKIPPED":
            severity_count[severity] += 1

    document = SimpleDocTemplate(
        report_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#17365D"),
        fontSize=22,
        spaceAfter=15
    )

    story = []

    story.append(
        Paragraph("WebGuard Security Report", title_style)
    )

    story.append(Spacer(1, 15))

    scan_time = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    summary_data = [
        ["Website", target_url],
        ["Scan Date", scan_time],
        ["Total Checks", str(len(results))],
        ["Passed", str(passed)],
        ["Failed", str(failed)],
        ["Informational", str(info)],
        ["Skipped", str(skipped)]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[130, 350]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#DCE6F1")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(summary_table)
    story.append(Spacer(1, 20))

    story.append(
        Paragraph("Severity Summary", styles["Heading2"])
    )

    severity_data = [["Severity", "Count"]]

    for severity, count in severity_count.items():
        severity_data.append([severity, str(count)])

    severity_table = Table(
        severity_data,
        colWidths=[240, 240]
    )

    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(severity_table)
    story.append(Spacer(1, 20))

    story.append(
        Paragraph("Detailed Findings", styles["Heading2"])
    )

    finding_data = [
        ["Security Check", "Status", "Severity", "Recommendation"]
    ]

    for result in results:
        finding_data.append([
            Paragraph(str(result["name"]), styles["BodyText"]),
            str(result["status"]),
            str(result["severity"]),
            Paragraph(
                str(result.get("recommendation", "")),
                styles["BodyText"]
            )
        ])

    finding_table = Table(
        finding_data,
        colWidths=[105, 55, 65, 255],
        repeatRows=1
    )

    finding_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6)
    ]))

    story.append(finding_table)

    document.build(story)

    print("\nPDF report generated successfully!")
    print("Location:", report_path)
