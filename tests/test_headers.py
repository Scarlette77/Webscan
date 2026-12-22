from src.checks.headers import check_security_headers
from src.models import Page, Severity


def ids(findings):
    return {f.check_id for f in findings}


def test_bare_response_flags_the_expected_headers():
    found = ids(check_security_headers(Page(url="http://localhost", status=200, headers={})))
    assert "missing-content-security-policy" in found
    assert "missing-x-content-type-options" in found
    assert "missing-clickjacking-protection" in found


def test_well_configured_response_is_clean():
    page = Page(
        url="http://localhost",
        status=200,
        headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
    )
    assert check_security_headers(page) == []


def test_csp_frame_ancestors_counts_as_clickjacking_protection():
    """Without this, a modern correctly-configured site gets a false positive."""
    page = Page(
        url="http://localhost",
        status=200,
        headers={"Content-Security-Policy": "frame-ancestors 'none'"},
    )
    assert "missing-clickjacking-protection" not in ids(check_security_headers(page))


def test_x_frame_options_also_counts():
    page = Page(url="http://localhost", status=200, headers={"X-Frame-Options": "DENY"})
    assert "missing-clickjacking-protection" not in ids(check_security_headers(page))


def test_hsts_only_flagged_on_https():
    plain = Page(url="http://localhost", status=200, headers={}, is_https=False)
    secure = Page(url="https://localhost", status=200, headers={}, is_https=True)
    assert "missing-hsts" not in ids(check_security_headers(plain))
    assert "missing-hsts" in ids(check_security_headers(secure))


def test_header_lookup_is_case_insensitive():
    page = Page(url="http://localhost", status=200, headers={"content-security-policy": "default-src 'self'"})
    assert "missing-content-security-policy" not in ids(check_security_headers(page))


def test_csp_missing_is_medium():
    findings = check_security_headers(Page(url="http://localhost", status=200, headers={}))
    csp = next(f for f in findings if f.check_id == "missing-content-security-policy")
    assert csp.severity == Severity.MEDIUM


def test_every_header_finding_has_the_owasp_category():
    page = Page(url="https://localhost", status=200, headers={}, is_https=True)
    findings = check_security_headers(page)
    assert len(findings) == 5
    assert all(f.owasp == "A02:2025 Security Misconfiguration" for f in findings)
