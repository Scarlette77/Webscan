from src.checks.cookies import check_cookies, parse_cookie
from src.models import Page, Severity


def test_parse_cookie_splits_name_and_attributes():
    name, attrs = parse_cookie("session=abc123; Path=/; HttpOnly; SameSite=Lax")
    assert name == "session"
    assert "httponly" in attrs and "samesite" in attrs and "path" in attrs


def test_bare_cookie_is_flagged_for_every_flag():
    page = Page(url="http://localhost", status=200, headers={"Set-Cookie": "session=abc; Path=/"})
    found = {f.check_id for f in check_cookies(page)}
    assert found == {"cookie-missing-httponly", "cookie-missing-secure", "cookie-missing-samesite"}


def test_fully_protected_cookie_is_clean():
    page = Page(
        url="https://localhost",
        status=200,
        headers={"Set-Cookie": "session=abc; HttpOnly; Secure; SameSite=Strict"},
        is_https=True,
    )
    assert check_cookies(page) == []


def test_missing_httponly_is_high():
    page = Page(url="http://localhost", status=200, headers={"Set-Cookie": "session=abc"})
    httponly = next(f for f in check_cookies(page) if f.check_id == "cookie-missing-httponly")
    assert httponly.severity == Severity.HIGH


def test_secure_is_downgraded_on_plain_http():
    """Demanding Secure on a local http:// app is noise, so it drops to INFO."""
    page = Page(url="http://localhost", status=200, headers={"Set-Cookie": "s=a"}, is_https=False)
    secure = next(f for f in check_cookies(page) if f.check_id == "cookie-missing-secure")
    assert secure.severity == Severity.INFO


def test_login_cookie_missing_httponly_stays_high():
    """True positive: a cookie that keeps someone logged in keeps full severity."""
    page = Page(url="http://localhost", status=200, headers={"Set-Cookie": "user_token=abc"})
    httponly = next(f for f in check_cookies(page) if f.check_id == "cookie-missing-httponly")
    assert httponly.severity == Severity.HIGH


def test_non_login_cookie_is_not_rated_high():
    """No overstating: stealing a 'theme' cookie cannot log anyone in, so it is one level lower."""
    page = Page(url="http://localhost", status=200, headers={"Set-Cookie": "theme=dark"})
    findings = check_cookies(page)
    httponly = next(f for f in findings if f.check_id == "cookie-missing-httponly")
    samesite = next(f for f in findings if f.check_id == "cookie-missing-samesite")
    assert httponly.severity == Severity.MEDIUM
    assert samesite.severity == Severity.LOW


def test_multiple_cookies_are_all_checked():
    page = Page(
        url="http://localhost",
        status=200,
        headers={"Set-Cookie": "a=1; HttpOnly; SameSite=Lax", "Set-Cookie#1": "b=2"},
    )
    names = {f.title for f in check_cookies(page)}
    assert any("'b'" in n for n in names)


def test_each_flag_has_its_own_owasp_category():
    page = Page(url="http://localhost", status=200, headers={"Set-Cookie": "session=abc"})
    categories = {f.check_id: f.owasp for f in check_cookies(page)}
    assert categories == {
        "cookie-missing-httponly": "A02:2025 Security Misconfiguration",
        "cookie-missing-secure": "A02:2025 Security Misconfiguration",
        "cookie-missing-samesite": "A01:2025 Broken Access Control",
    }