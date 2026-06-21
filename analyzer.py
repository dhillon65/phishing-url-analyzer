"""
Phishing URL Analyzer

Detects common phishing indicators:
- Long URLs
- IP-based URLs
- Suspicious keywords
- Excessive subdomains
- URL shorteners
- URL obfuscation symbols
"""

from urllib.parse import urlparse
import ipaddress


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "password",
    "banking",
    "signin",
    "wallet",
]

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
}


def is_ip_address(hostname):
    """
    Check whether hostname is an IP address.
    """
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def analyze_url(url):
    """
    Analyze URL and return phishing indicators.
    """

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    risk_score = 0
    findings = []

    # URL length
    if len(url) > 75:
        risk_score += 2
        findings.append("Long URL detected")

    # IP-based URL
    if is_ip_address(hostname):
        risk_score += 3
        findings.append("IP address used instead of domain")

    # Suspicious keywords
    keyword_matches = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url.lower():
            keyword_matches.append(keyword)

    if keyword_matches:
        risk_score += len(keyword_matches)

        for keyword in keyword_matches:
            findings.append(f"Suspicious keyword detected: {keyword}")

    # Excessive subdomains
    if hostname:
        parts = hostname.split(".")
        if len(parts) > 4:
            risk_score += 2
            findings.append("Excessive subdomains detected")

    # URL shortener
    if hostname.lower() in SHORTENERS:
        risk_score += 2
        findings.append("URL shortener detected")

    # @ symbol
    if "@" in url:
        risk_score += 3
        findings.append("@ symbol detected")

    # Multiple hyphens
    if hostname.count("-") >= 2:
        risk_score += 1
        findings.append("Multiple hyphens in domain")

    return {
        "url": url,
        "risk_score": risk_score,
        "findings": findings,
        "risk_level": get_risk_level(risk_score),
    }


def get_risk_level(score):
    """
    Convert score into a risk category.
    """
    if score <= 2:
        return "Low"

    if score <= 5:
        return "Medium"

    return "High"


def print_report(result):
    """
    Pretty-print analysis results.
    """

    print("\n========== URL ANALYSIS REPORT ==========")
    print(f"URL        : {result['url']}")
    print(f"Risk Score : {result['risk_score']}")
    print(f"Risk Level : {result['risk_level']}")
    print("\nFindings:")

    if not result["findings"]:
        print("  No suspicious indicators found.")
    else:
        for finding in result["findings"]:
            print(f"  - {finding}")

    print("=========================================")


if __name__ == "__main__":
    user_url = input("Enter URL: ").strip()

    result = analyze_url(user_url)

    print_report(result)