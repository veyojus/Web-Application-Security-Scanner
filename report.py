
def security_recommendations(header):
    recommendations = {
        "Strict-Transport-Security": "Configure HSTS and enforce HTTPS.",
        "Content-Security-Policy": "Define a Content Security Policy.",
        "X-Content-Type-Options": "Set the value to nosniff.",
        "X-Frame-Options": "Set the value to DENY or SAMEORIGIN."
    }

    return recommendations.get(header, "No recommendation available")


def display_report(report):
    print("========== Security Scan Report ==========")
    print("Website:", report["url"])
    print("HTTP Status:", report["http_status"])
    print("HTTPS:", report["https"])
    print("Server:", report["server"])

    print("\nMissing Security Headers:")

    for header in report["missing_headers"]:
        print("\n", header, ":", report["severity"][header])
        print("Recommendation:", security_recommendations(header))

    print("\nCookie Security:")

    if report["cookies"]:
        for cookie in report["cookies"]:
            print("\nCookie Name:", cookie["name"])
            print("Secure:", "Present" if cookie["secure"] else "Missing")
            print("HttpOnly:", "Present" if cookie["httponly"] else "Missing")
            print("SameSite:", "Present" if cookie["samesite"] else "Missing")
    else:
        print("No cookies found.")
