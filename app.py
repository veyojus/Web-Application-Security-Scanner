
from urllib.parse import urlparse
from scanner import scan_website
from report import display_report

url = input("Enter Website URL: ")

parsed_url = urlparse(url)

if parsed_url.scheme in ("http", "https") and parsed_url.netloc:
    result = scan_website(url)

    if result is not None:
        display_report(result)
else:
    print("Invalid URL. Enter a valid URL starting with http:// or https://")
