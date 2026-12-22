"""Files that should not be reachable from the internet.

This is the one check that makes extra requests, so keep the list short and the
delay polite. Expand WORDLIST as you learn about more of them -- that is part of
the project, not something to copy from a 10,000-line list.
"""
from urllib.parse import urljoin

from ..models import OWASP_ACCESS, Finding, Page, Severity

# (path, severity, why it matters)
WORDLIST = [
    ("/.env", Severity.HIGH, "environment files usually hold database passwords and API keys"),
    ("/.git/config", Severity.HIGH, "an exposed .git directory can leak your entire source history"),
    ("/backup.zip", Severity.HIGH, "backups often contain credentials and full source code"),
    ("/config.json", Severity.MEDIUM, "config files often hold secrets"),
    ("/admin", Severity.MEDIUM, "an admin panel reachable without authentication is a common way in"),
    ("/server-status", Severity.MEDIUM, "Apache status pages expose internal request details"),
    ("/.DS_Store", Severity.LOW, "reveals file and folder names from the developer's machine"),
]

# An address no real site has. If it returns 200, the site answers EVERY address
# with a page (a "soft 404"), so a 200 on its own proves nothing.
SOFT_404_PROBE = "/webscan-soft-404-probe-7f3a9c"


def check_exposed_paths(base_url: str, fetch) -> list[Finding]:
    """`fetch` is a function taking a url and returning a Page or None.

    Passing it in (instead of making requests here) keeps this testable without
    a network: tests pass a fake fetch function.
    """
    findings = []

    # Ask for a made-up address first and remember what a "not found" looks like here.
    probe = fetch(urljoin(base_url, SOFT_404_PROBE))
    catch_all_body = probe.body if (probe is not None and probe.status == 200) else None

    for path, severity, why in WORDLIST:
        url = urljoin(base_url, path)
        page = fetch(url)
        if page is None or page.status != 200 or not page.body.strip():
            continue
        # Identical to the made-up address: it is the site's catch-all page, not the file.
        if page.body == catch_all_body:
            continue
        findings.append(
            Finding(
                check_id="exposed-path",
                severity=severity,
                title=f"{path} is publicly reachable",
                evidence=f"GET {url} returned 200 with {len(page.body)} bytes -- {why}.",
                fix=f"Block {path} at the web server, or move it outside the web root.",
                url=url,
                owasp=OWASP_ACCESS,
            )
        )
    return findings
