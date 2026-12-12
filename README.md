WebGuard: Web Application Security Scanner

WebGuard is a Python-based web application security scanner that identifies common website security weaknesses through automated checks. It includes a Flask-based dashboard for scanning websites, reviewing findings, browsing scan history, comparing scans, and downloading reports.

> **Ethical use:** WebGuard is for educational purposes and authorized security testing only. See [Ethical Use Disclaimer](#ethical-use-disclaimer).

## Table of Contents

- [Features](#features)
- [Technologies Used](#technologies-used)
- [Project Structure](#project-structure)
- [Installation and Setup](#installation-and-setup)
- [Usage](#usage)
- [Reports](#reports)
- [Ethical Use Disclaimer](#ethical-use-disclaimer)
- [Project Purpose](#project-purpose)

---

## Features

| Feature | Description |
|---|---|
| HTTPS Security Check | Checks whether a website uses HTTPS. |
| SSL/TLS Analysis | Examines SSL/TLS certificate information and validity. |
| Security Header Analysis | Checks for important HTTP security headers. |
| Cookie Security Analysis | Examines cookie security attributes. |
| Information Exposure Check | Identifies certain publicly accessible information. |
| Multiple Report Formats | Generates HTML, PDF, and JSON reports. |
| Scan History | Maintains records of previous scans. |
| Scan Comparison | Compares two scans to identify recurring, new, and resolved findings. |
| Web Dashboard | Provides a browser-based interface built with Flask. |

---
##  Dashboard Preview

![WebGuard Dashboard](screenshots/dashboard.png)
## Technologies Used

| Category | Technology |
|---|---|
| Language | Python |
| Web framework | Flask |
| Frontend | HTML, CSS, JavaScript |
| HTTP requests | Requests |
| PDF generation | ReportLab |
| Data format | JSON |

---

## Project Structure

```text
WebGuard/
├── app.py                  # Flask application
├── main.py                 # Core scanner logic
├── comparison.py           # Scan comparison logic
├── report_generator.py     # HTML report generation
├── pdf_generator.py        # PDF report generation
├── json_generator.py       # JSON report generation
├── requirements.txt        # Project dependencies
├── README.md               # Project documentation
│
├── templates/
│   ├── index.html          # Dashboard page
│   └── history.html        # Scan history page
│
├── static/
│   ├── style.css           # Stylesheet
│   └── script.js           # Client-side scripts
│
└── reports/                # Generated scan reports
```

---

## Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd WebGuard
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the virtual environment

**Windows (PowerShell):**

```powershell
.\venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python app.py
```

### 6. Open the dashboard

Visit [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

---

## Usage

1. Open the dashboard in your browser.
2. Enter the URL of a website you own or have permission to test.
3. Start the scan and review the findings, which are grouped by status (PASS, FAIL, INFO) and severity (High, Medium, Low, Info).
4. Download the report in your preferred format.
5. Use the history page to review earlier scans or compare two scans.

---

## Reports

WebGuard generates reports in three formats, all downloadable from the dashboard.

| Format | Use case |
|---|---|
| HTML | Viewing in a browser. |
| PDF | Sharing and printing. |
| JSON | Further processing or integration with other tools. |

Severity ratings are project-defined heuristics and are not formal CVSS scores.

---

## Ethical Use Disclaimer

WebGuard is intended for educational purposes and authorized security testing only.

- Only scan websites that you own or have explicit permission to assess.
- This project performs basic security checks. It is not a replacement for a professional penetration test or a comprehensive security audit.
- The author accepts no responsibility for misuse of this tool.

---

## Project Purpose

This project was developed to strengthen practical knowledge of Python programming, web technologies, and fundamental web application security concepts.

It demonstrates the implementation of automated security checks, report generation, and a web-based security monitoring interface.