
def check_security_headers(response):
    missing_headers = []

    headers_to_check = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options"
    ]

    for header in headers_to_check:
        if header not in response.headers:
            missing_headers.append(header)

    return missing_headers


def assign_severity(missing_headers):
    severity = {}

    for header in missing_headers:
        if header == "Strict-Transport-Security":
            severity[header] = "High"
        elif header == "Content-Security-Policy":
            severity[header] = "Medium"
        elif header == "X-Content-Type-Options":
            severity[header] = "Low"
        elif header == "X-Frame-Options":
            severity[header] = "Medium"

    return severity


def check_cookies(response):
    cookie_findings = []

    for history_response in response.history:
        for cookie in history_response.cookies:
            cookie_info = {
                "name": cookie.name,
                "secure": cookie.secure,
                "httponly": "httponly" in cookie._rest,
                "samesite": cookie._rest.get("SameSite")
            }
            cookie_findings.append(cookie_info)

    for cookie in response.cookies:
        cookie_info = {
            "name": cookie.name,
            "secure": cookie.secure,
            "httponly": "httponly" in cookie._rest,
            "samesite": cookie._rest.get("SameSite")
        }
        cookie_findings.append(cookie_info)

    return cookie_findings
