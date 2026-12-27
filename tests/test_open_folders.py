import pytest

from src.checks.open_folders import check_open_folders
from src.models import Page, Severity

SITE = "http://localhost:3000"


def fake_fetch(ftp_body: str, status: int = 200):
    """A site where only /ftp/ exists."""
    def fetch(url: str):
        if url.endswith("/ftp/"):
            return Page(url=url, status=status, body=ftp_body)
        return Page(url=url, status=404)
    return fetch


@pytest.mark.parametrize(
    "title", ["listing directory /ftp/", "Index of /ftp/", "Directory listing for /ftp/"]
)
def test_open_folder_is_found(title):
    findings = check_open_folders(SITE, fake_fetch(f"<html><title>{title}</title></html>"))
    assert [f.title for f in findings] == ["/ftp/ shows its file list to anyone"]
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].owasp == "A02:2025 Security Misconfiguration"


def test_normal_page_is_not_flagged():
    """No false positives: a page that only talks about file lists is fine."""
    body = "<title>My blog</title><p>How to turn off the Index of / page</p>"
    assert check_open_folders(SITE, fake_fetch(body)) == []


def test_blocked_folder_is_not_flagged():
    body = "<title>Index of /ftp/</title>"
    assert check_open_folders(SITE, fake_fetch(body, status=403)) == []


def test_unreachable_site_does_not_crash():
    assert check_open_folders(SITE, lambda url: None) == []
