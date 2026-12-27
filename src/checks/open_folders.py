"""Folders that show their full file list to anyone (a "directory listing").

It only reads the list page. It never opens the files inside.
"""
import re
from urllib.parse import urljoin

from ..models import OWASP_CONFIG, Finding, Severity

# Kept short on purpose: each one is an extra request.
FOLDERS = ["/ftp/", "/backup/", "/uploads/", "/files/"]

# How common servers title these pages: Apache and nginx, Python, Express.
LISTING_TITLE = re.compile(
    r"<title>\s*(index of /|directory listing for /|listing directory /)", re.IGNORECASE
)


def check_open_folders(base_url: str, fetch) -> list[Finding]:
    """`fetch` takes a url and returns a Page or None, as in exposed_paths."""
    findings = []
    for folder in FOLDERS:
        url = urljoin(base_url, folder)
        page = fetch(url)
        if page is None or page.status != 200:
            continue
        match = LISTING_TITLE.search(page.body)
        if match is None:
            continue
        findings.append(
            Finding(
                check_id="open-folder",
                severity=Severity.MEDIUM,
                title=f"{folder} shows its file list to anyone",
                evidence=f"GET {url} returned a page titled '{match.group(1)}...' -- "
                "visitors can see every file name and look for private ones.",
                fix="Turn off directory listing in the server config, and move private files out.",
                url=url,
                owasp=OWASP_CONFIG,
            )
        )
    return findings
