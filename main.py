from report_generator import generate_html_report
from pdf_generator import generate_pdf_report
from json_generator import generate_json_report
import os
import shutil
import requests
from urllib.parse import urlparse
import ssl
import socket
import argparse
from datetime import datetime, timezone

# Store scan results
results = []


def add_result(name, status, severity, recommendation=""):
    results.append({
        "name": name,
        "status": status,
        "severity": severity,
        "recommendation": recommendation
    })


# Validate URL
def validate_url(url):
    parsed = urlparse(url)

    return (
        parsed.scheme in ["http", "https"]
        and bool(parsed.hostname)
    )


# Check cookie attributes
def get_cookie_attribute(cookie, attribute):
    for key, value in cookie._rest.items():
        if key.lower() == attribute.lower():
            return value

    return None


# Main scanner

def analyze_certificate(url):

    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or 443

    print("\n4. SSL/TLS Certificate Analysis")

    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as tls_connection:

                certificate = tls_connection.getpeercert()

                # Certificate expiration date
                expiry_timestamp = ssl.cert_time_to_seconds(
                    certificate["notAfter"]
                )

                expiry_date = datetime.fromtimestamp(
                    expiry_timestamp, timezone.utc
                )

                current_date = datetime.now(timezone.utc)

                days_remaining = (
                    expiry_date - current_date
                ).days

                print("Hostname:", hostname)
                print("Certificate Expiry:", expiry_date)
                print("Days Remaining:", days_remaining)

                # Certificate validity
                add_result(
                    "TLS Certificate Validation",
                    "PASS",
                    "Pass"
                )

                # Expiration check
                if days_remaining <= 30:

                    add_result(
                        "Certificate Expiration",
                        "FAIL",
                        "Medium",
                        "Renew the certificate before it expires."
                    )

                    print("[WARNING] Certificate expires soon.")

                else:

                    add_result(
                        "Certificate Expiration",
                        "PASS",
                        "Pass"
                    )

                    print("[PASS] Certificate has sufficient validity.")

                # Certificate issuer
                issuer = certificate.get("issuer", ())

                issuer_name = ", ".join(
                    value
                    for group in issuer
                    for key, value in group
                    if key == "commonName"
                )

                print("Certificate Issuer:", issuer_name or "Not available")

                # Certificate subject
                subject = certificate.get("subject", ())

                subject_name = ", ".join(
                    value
                    for group in subject
                    for key, value in group
                    if key == "commonName"
                )

                print("Certificate Subject:", subject_name or "Not available")

                # TLS version
                tls_version = tls_connection.version()

                print("TLS Version:", tls_version)

                print("[PASS] Hostname and certificate verification succeeded.")

    except ssl.SSLCertVerificationError as error:

        print("[WARNING] Certificate verification failed:", error)

        add_result(
            "TLS Certificate Validation",
            "FAIL",
            "High",
            "Investigate and correct the certificate validation problem."
        )

    except (OSError, ssl.SSLError, ValueError) as error:

        print("[WARNING] Certificate analysis failed:", error)

        add_result(
            "TLS Certificate Analysis",
            "FAIL",
            "Medium",
            "Check the HTTPS connection and certificate configuration."
        )


def analyze_information_exposure(url):

    print("\n5. Information Exposure Analysis")

    base_url = urlparse(url)
    website = f"{base_url.scheme}://{base_url.netloc}"

    # 1. Check robots.txt
    print("\nChecking robots.txt...")

    try:
        robots = requests.get(
            website + "/robots.txt",
            timeout=10
        )

        if robots.status_code == 200:
            print("[INFO] robots.txt is publicly accessible.")
            print("Content preview:")
            print(robots.text[:300])

            add_result(
                "Public robots.txt",
                "INFO",
                "Info",
                "Review its contents for accidentally exposed sensitive paths."
            )

        elif robots.status_code == 404:
            print("[INFO] robots.txt not found.")

            add_result(
                "robots.txt",
                "INFO",
                "Info",
                "No robots.txt file was found. This is not necessarily a security issue."
            )

        else:
            print("[INFO] robots.txt returned:", robots.status_code)

            add_result(
                "robots.txt",
                "INFO",
                "Info",
                "Review the HTTP response if needed."
            )

    except requests.exceptions.RequestException as error:
        print("robots.txt check failed:", error)



   

    # 2. Check sitemap.xml
    print("\nChecking sitemap.xml...")

    try:
        sitemap = requests.get(
            website + "/sitemap.xml",
            timeout=10
        )

        if sitemap.status_code == 200:
            print("[INFO] Sitemap is publicly accessible.")

            add_result(
                "Public sitemap.xml",
                "INFO",
                "Info",
                "Review the sitemap for URLs that should not be publicly listed."
            )

        elif sitemap.status_code == 404:
            print("[INFO] Sitemap not found.")

            add_result(
                "sitemap.xml",
                "INFO",
                "Info",
                "No sitemap was found. This is not necessarily a security issue."
            )

        else:
            print("Sitemap returned:", sitemap.status_code)

            add_result(
                "sitemap.xml",
                "INFO",
                "Info",
                "Review the HTTP response if needed."
            )

    except requests.exceptions.RequestException as error:
        print("Sitemap check failed:", error)

    # 3. Check server information disclosure
    print("\nChecking server information...")

    try:
        response = requests.get(
            url,
            timeout=10
        )

        server = response.headers.get("Server")
        powered_by = response.headers.get("X-Powered-By")

        if server:
            print("[INFO] Server information disclosed:", server)

            add_result(
                "Server Header Disclosure",
                "INFO",
                "Info",
                "Consider minimizing unnecessary server information."
            )
        else:
            print("[PASS] Server header not disclosed.")

            add_result(
                "Server Header Disclosure",
                "PASS",
                "Pass"
            )

        if powered_by:
            print("[INFO] Technology disclosed:", powered_by)

            add_result(
                "Technology Information Disclosure",
                "INFO",
                "Info",
                "Consider removing unnecessary X-Powered-By information."
            )
        else:
            print("[PASS] X-Powered-By header not disclosed.")

            add_result(
                "Technology Information Disclosure",
                "PASS",
                "Pass"
            )

    except requests.exceptions.RequestException as error:
        print("Server information check failed:", error)

    # 4. Check common public metadata files
    print("\nChecking public metadata files...")

    public_paths = [
        "/.well-known/security.txt",
        "/humans.txt"
    ]

    for path in public_paths:

        try:
            result = requests.get(
                website + path,
                timeout=10
            )

            if result.status_code == 200:
                print("[INFO] Public file found:", path)

                add_result(
                    "Public metadata: " + path,
                    "INFO",
                    "Info",
                    "Review the contents for unintended information disclosure."
                )

            elif result.status_code == 404:
                print("[INFO] Not found:", path)

                add_result(
                    "Public metadata: " + path,
                    "INFO",
                    "Info",
                    "File not found. This is not necessarily a security issue."
                )

            else:
                print("[INFO]", path,
                      "returned", result.status_code)

        except requests.exceptions.RequestException as error:
            print("File check failed:", error)

    print("\nInformation exposure analysis completed!")


def scan_website(url, skip_ssl=False, skip_headers=False, skip_cookies=False, skip_info=False, output_dir="reports"):

    results.clear()

    if not validate_url(url):
        print("Invalid URL!")
        return

    print("\nStarting WebGuard Security Scan...")
    print("=" * 50)

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True
        )

        print("Website:", response.url)
        print("Status Code:", response.status_code)

        # 1. HTTPS Check
        print("\n1. HTTPS Security Check")

        if response.url.startswith("https://"):
            add_result(
                "HTTPS",
                "PASS",
                "Pass"
            )
        else:
            add_result(
                "HTTPS",
                "FAIL",
                "High",
                "Use HTTPS with a valid TLS certificate."
            )
       # 2. SSL/TLS Certificate Analysis
        if skip_ssl:
            print("\n4. SSL/TLS Certificate Analysis")
            print("[SKIP] SSL/TLS analysis disabled by user.")

            add_result(
                "SSL/TLS Certificate Analysis",
                "SKIPPED",
                "Info",
                "Skipped by user configuration."
            )

        elif response.url.startswith("https://"):
            analyze_certificate(response.url)

        else:
            print("\n4. SSL/TLS Certificate Analysis")
            print("[SKIP] HTTPS is not available.")
              # 2. Security Header Check
        if skip_headers:
            print("\n2. HTTP Security Headers")
            print("[SKIP] Security header analysis disabled by user.")

            add_result(
                "HTTP Security Headers",
                "SKIPPED",
                "Info",
                "Skipped by user configuration."
            )

        else:
            print("\n2. HTTP Security Headers")

            security_headers = {
                "Content-Security-Policy": (
                    "Medium",
                    "Configure an appropriate Content Security Policy."
                ),
                "Strict-Transport-Security": (
                    "Medium",
                    "Configure HTTP Strict Transport Security."
                ),
                "X-Frame-Options": (
                    "Low",
                    "Configure an appropriate anti-framing policy."
                ),
                "X-Content-Type-Options": (
                    "Low",
                    "Set X-Content-Type-Options to nosniff."
                ),
                "Referrer-Policy": (
                    "Low",
                    "Configure a suitable Referrer Policy."
                )
            }

            for header, details in security_headers.items():
                severity, recommendation = details

                if header in response.headers:
                    add_result(header, "PASS", "Pass")
                else:
                    add_result(
                        header,
                        "FAIL",
                        severity,
                        recommendation
                    )

                # 3. Cookie Security Check
        if skip_cookies:
            print("\n3. Cookie Security Check")
            print("[SKIP] Cookie security analysis disabled by user.")

            add_result(
                "Cookie Security Check",
                "SKIPPED",
                "Info",
                "Skipped by user configuration."
            )

        else:
            print("\n3. Cookie Security Check")

            if not response.cookies:
                print("No cookies were received.")

            else:
                for cookie in response.cookies:

                    print("\nCookie:", cookie.name)

                    # Secure attribute
                    if cookie.secure:
                        add_result(cookie.name + " - Secure", "PASS", "Pass")
                    else:
                        add_result(
                            cookie.name + " - Secure",
                            "FAIL",
                            "Medium",
                            "Enable the Secure cookie attribute."
                        )

                    # HttpOnly attribute
                    if get_cookie_attribute(cookie, "HttpOnly") is not None:
                        add_result(cookie.name + " - HttpOnly", "PASS", "Pass")
                    else:
                        add_result(
                            cookie.name + " - HttpOnly",
                            "FAIL",
                            "Medium",
                            "Enable the HttpOnly cookie attribute."
                        )

                    # SameSite attribute
                    samesite = get_cookie_attribute(cookie, "SameSite")

                    if samesite:
                        add_result(cookie.name + " - SameSite", "PASS", "Pass")
                    else:
                        add_result(
                            cookie.name + " - SameSite",
                            "FAIL",
                            "Low",
                            "Configure an appropriate SameSite policy."
                        )
       # 5. Information Exposure Analysis
        if skip_info:
            print("\n5. Information Exposure Analysis")
            print("[SKIP] Information exposure analysis disabled by user.")

            add_result(
                "Information Exposure Analysis",
                "SKIPPED",
                "Info",
                "Skipped by user configuration."
            )

        else:
            analyze_information_exposure(response.url)
        # 4. Security Assessment Report
        print("\n" + "=" * 50)
        print("WEBGUARD SECURITY REPORT")
        print("=" * 50)

        passed = sum(
            1 for item in results
            if item["status"] == "PASS"
        )

        failed = sum(
            1 for item in results
            if item["status"] == "FAIL"
        )
        info = sum(
            1 for item in results
            if item["status"] == "INFO"
        )
        skipped = sum(
            1 for item in results
            if item["status"] == "SKIPPED"
        )
        print("\nTotal Checks:", len(results))
        print("Passed:", passed)
        print("Failed:", failed)
        print("Informational:", info)
        print("Skipped:", skipped)
        print("\nSeverity Summary:")

        for severity in ["High", "Medium", "Low", "Info"]:
            count = sum(
                1 for item in results
                 if item["severity"] == severity
                and item["status"] != "SKIPPED"
            )
            print(severity + ":", count)

        print("\nDetailed Findings:")

        for item in results:

            if item["status"] in ["FAIL", "INFO"]:

                print("\n[" + item["severity"] + "]",
                      item["name"])

                print("Recommendation:",
                      item["recommendation"])
        generate_html_report(results, url, output_dir)
        generate_pdf_report(results, url,output_dir)
        generate_json_report(results, url, output_dir)
        # Save timestamped copies of reports
        history_dir = os.path.join(output_dir, "history")
        os.makedirs(history_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

        for extension in ["html", "pdf", "json"]:
            source = os.path.join(
                output_dir,
                f"scan_report.{extension}"
            )

            destination = os.path.join(
                history_dir,
                f"scan_{timestamp}.{extension}"
            )

            if os.path.exists(source):
                shutil.copy2(source, destination)

        print("\nScan history saved successfully!")
        print("\nScan completed!")
        print("=" * 50)

    except requests.exceptions.RequestException as error:
        print("\nScan failed:", error)
    return results

# Run scanner

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="WebGuard - Web Application Security Scanner"
    )

    parser.add_argument(
        "url",
        nargs="?",
        help="Target website URL"
    )

    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Folder to save scan reports"
    )

    parser.add_argument(
        "--skip-ssl",
        action="store_true",
        help="Skip SSL/TLS certificate analysis"
    )

    parser.add_argument(
        "--skip-headers",
        action="store_true",
        help="Skip HTTP security header analysis"
    )

    parser.add_argument(
        "--skip-cookies",
        action="store_true",
        help="Skip cookie security analysis"
    )

    parser.add_argument(
        "--skip-info",
        action="store_true",
        help="Skip information exposure analysis"
    )

    args = parser.parse_args()

    if args.url:
        target = args.url.strip()
    else:
        target = input("Enter website URL: ").strip()

    scan_website(
        target,
        skip_ssl=args.skip_ssl,
        skip_headers=args.skip_headers,
        skip_cookies=args.skip_cookies,
        skip_info=args.skip_info,
        output_dir=args.output_dir
    )
