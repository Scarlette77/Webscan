"""Security response headers.

Each header is a browser instruction. Missing ones are not bugs by themselves --
they remove a layer of defence that would have limited the damage of a bug
elsewhere. That nuance matters: report them as weaknesses, not as "hacked".
"""
from ..models import OWASP_CONFIG, Finding, Page, Severity

# (header, severity if missing, what it does, how to fix)
EXPECTED = [
    (
        "Content-Security-Policy",
        Severity.MEDIUM,
        "controls which scripts the browser will run, which is the main defence that "
        "limits cross-site scripting (XSS)",
        "Add a Content-Security-Policy header. Start with a report-only policy so you "
        "can see what would break before enforcing it.",
    ),
    (
        "X-Content-Type-Options",
        Severity.LOW,
        "stops the browser guessing a file's type, which can turn an uploaded text file "
        "into executable script",
        "Add: X-Content-Type-Options: nosniff",
    ),
    (
        "Referrer-Policy",
        Severity.LOW,
        "controls how much of the current URL is sent to other sites, which can leak "
        "tokens sitting in query strings",
        "Add: Referrer-Policy: strict-origin-when-cross-origin",
    ),
]


def check_security_headers(page: Page) -> list[Finding]:
    findings: list[Finding] = []

    for name, severity, purpose, fix in EXPECTED:
        if page.header(name) is None:
            findings.append(
                Finding(
                    check_id=f"missing-{name.lower()}",
                    severity=severity,
                    title=f"Missing {name}",
                    evidence=f"The response had no {name} header. This header {purpose}.",
                    fix=fix,
                    url=page.url,
                    owasp=OWASP_CONFIG,
                )
            )

    # Clickjacking protection can come from EITHER header, so check them together,
    # otherwise you report a false positive on a correctly configured modern site.
    csp = page.header("Content-Security-Policy") or ""
    if page.header("X-Frame-Options") is None and "frame-ancestors" not in csp.lower():
        findings.append(
            Finding(
                check_id="missing-clickjacking-protection",
                severity=Severity.MEDIUM,
                title="No clickjacking protection",
                evidence=(
                    "Neither X-Frame-Options nor a CSP frame-ancestors directive was present, "
                    "so another site could load this page invisibly in a frame and trick users "
                    "into clicking things (clickjacking)."
                ),
                fix="Add 'frame-ancestors' to your CSP, or send X-Frame-Options: DENY.",
                url=page.url,
                owasp=OWASP_CONFIG,
            )
        )

    # HSTS only means anything over HTTPS; flagging it on a local http:// app is noise.
    if page.is_https and page.header("Strict-Transport-Security") is None:
        findings.append(
            Finding(
                check_id="missing-hsts",
                severity=Severity.MEDIUM,
                title="Missing Strict-Transport-Security",
                evidence=(
                    "The site is served over HTTPS but does not send HSTS, so a browser can "
                    "still be downgraded to plain HTTP on the first visit."
                ),
                fix="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                url=page.url,
                owasp=OWASP_CONFIG,
            )
        )

    return findings
