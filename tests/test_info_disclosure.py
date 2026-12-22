from src.checks.info_disclosure import check_info_disclosure
from src.models import Page, Severity


def make_page(headers: dict) -> Page:
    """A fake response with the given headers, so tests need no network."""
    return Page(url="http://localhost", status=200, headers=headers)


def test_full_version_is_flagged():
    findings = check_info_disclosure(make_page({"Server": "nginx/1.25.3"}))
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW
    assert "nginx/1.25.3" in findings[0].evidence
    assert findings[0].owasp == "A01:2025 Broken Access Control"


def test_major_version_after_slash_is_flagged():
    """PHP/8 has no dot, so the old digits-dot-digits rule missed it."""
    findings = check_info_disclosure(make_page({"X-Powered-By": "PHP/8"}))
    assert len(findings) == 1


def test_name_without_version_is_not_flagged():
    """No false positives: a product name, even one with a digit in it, is fine."""
    assert check_info_disclosure(make_page({"Server": "nginx"})) == []
    assert check_info_disclosure(make_page({"Server": "Web2Go"})) == []


def test_missing_headers_are_not_flagged():
    assert check_info_disclosure(make_page({})) == []
