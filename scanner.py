
import requests
from urllib.parse import urlparse

from analyzer import check_security_headers, assign_severity, check_cookies

report = {
    "url": "",
    "https": "",
    "http_status": "",
    "server": "",
    "missing_headers": [],
    "severity": {},
    "cookies": []
}

def scan_website(url):
    report["url"] = url
    report["missing_headers"] = []
    report["severity"] = {}
    report["cookies"] = []
    report["http_status"] = ""
    report["server"] = ""

    if urlparse(url).scheme == "https":
        report["https"] = "enabled"
    else:
        report["https"] = "not enabled"

    try:
        response = requests.get(url, timeout=10)

        report["http_status"] = response.status_code
        report["server"] = response.headers.get("Server", "Not disclosed")
        report["cookies"] = check_cookies(response)

        missing_headers = check_security_headers(response)
        report["missing_headers"] = missing_headers
        report["severity"] = assign_severity(missing_headers)

        return report

    except requests.exceptions.SSLError as e:
        print("SSL Certificate Error:", e)

    except requests.exceptions.RequestException as e:
        print("Error:", e)
