"""Version banners.

Telling the world you run 'Apache/2.4.49' saves an attacker a step: they can look up
which known flaws that exact version has. Low severity on its own, but free to fix.
"""
import re

from ..models import OWASP_ACCESS, Finding, Page, Severity

BANNER_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]
HAS_VERSION = re.compile(r"\d+\.\d+|/\d+")


def check_info_disclosure(page: Page) -> list[Finding]:
    findings = []
    for name in BANNER_HEADERS:
        value = page.header(name)
        if value and HAS_VERSION.search(value):
            findings.append(
                Finding(
                    check_id="version-disclosure",
                    severity=Severity.LOW,
                    title=f"{name} header reveals a version number",
                    evidence=f"{name}: {value}",
                    fix=f"Remove or shorten the {name} header in your server config.",
                    url=page.url,
                    owasp=OWASP_ACCESS,
                )
            )
    return findings
