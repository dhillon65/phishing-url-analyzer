from analyzer import analyze_url


def test_safe_url():
    result = analyze_url("https://www.google.com")

    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low"


def test_ip_address_url():
    result = analyze_url(
        "http://192.168.1.1/login"
    )

    assert result["risk_score"] >= 4


def test_suspicious_keywords():
    result = analyze_url(
        "https://secure-login-update-account.com"
    )

    assert result["risk_score"] >= 4


def test_url_shortener():
    result = analyze_url(
        "https://bit.ly/abc123"
    )

    assert result["risk_score"] >= 2


def test_at_symbol():
    result = analyze_url(
        "http://paypal.com@evil-site.com"
    )

    assert result["risk_score"] >= 3


def test_long_url():
    long_url = (
        "https://example.com/"
        + "a" * 100
    )

    result = analyze_url(long_url)

    assert result["risk_score"] >= 2