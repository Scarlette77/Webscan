"""Cookie flags.

A session cookie is the thing an attacker most wants. Three flags protect it:
  HttpOnly  -- JavaScript cannot read it, so an XSS bug cannot steal the session
  Secure    -- it is never sent over plain HTTP
  SameSite  -- it is not sent on requests started by other sites (CSRF defence)
"""
from ..models import OWASP_ACCESS, OWASP_CONFIG, Finding, Page, Severity

FLAGS = [
    ("httponly", Severity.HIGH, "JavaScript can read this cookie, so any XSS bug could steal it",
     "Add the HttpOnly flag.", OWASP_CONFIG),
    ("secure", Severity.MEDIUM, "the cookie can be sent over plain HTTP, where it can be read in transit",
     "Add the Secure flag (and serve the site over HTTPS).", OWASP_CONFIG),
    ("samesite", Severity.MEDIUM, "the cookie is sent on cross-site requests, which enables CSRF",
     "Add SameSite=Lax (or Strict if the app allows it).", OWASP_ACCESS),
]

# Words that usually mean "this cookie keeps someone logged in".
# A guess based on the name only: a site could call its login cookie anything.
SESSION_WORDS = ("session", "sid", "auth", "token", "login")


def looks_like_session_cookie(name: str) -> bool:
    """True if the cookie name suggests it holds a login session."""
    lowered = name.lower()
    return any(word in lowered for word in SESSION_WORDS)


def parse_cookie(raw: str) -> tuple[str, set[str]]:
    """Split one Set-Cookie value into (cookie_name, set_of_lowercase_attribute_names)."""
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:] if p}
    return name, attrs


def check_cookies(page: Page) -> list[Finding]:
    findings: list[Finding] = []
    for raw in page.header_list("Set-Cookie"):
        name, attrs = parse_cookie(raw)
        if not name:
            continue
        for flag, severity, why, fix, owasp in FLAGS:
            if flag not in attrs:
                adjusted = severity
                # Stealing a non-login cookie does not let anyone log in, so drop one level.
                if not looks_like_session_cookie(name):
                    adjusted = Severity(max(adjusted - 1, Severity.INFO))
                # Secure on a local http:// app is expected, so soften it rather than shout.
                if flag == "secure" and not page.is_https:
                    adjusted = Severity.INFO
                findings.append(
                    Finding(
                        check_id=f"cookie-missing-{flag}",
                        severity=adjusted,
                        title=f"Cookie '{name}' is missing {flag}",
                        evidence=f"Set-Cookie: {raw[:120]} -- {why}.",
                        fix=fix,
                        url=page.url,
                        owasp=owasp,
                    )
                )
    return findings
