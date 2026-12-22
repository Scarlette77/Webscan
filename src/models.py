"""Shared data shapes.

Checks take a `Page` (what we got back from one request) and return `Finding`s.
Keeping them as plain dataclasses means every check is a pure function: easy to
test with made-up data and no network.
"""
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Higher number = more urgent. IntEnum so findings sort by severity."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name


@dataclass
class Page:
    """One HTTP response, reduced to what the checks care about."""
    url: str
    status: int
    headers: dict = field(default_factory=dict)
    body: str = ""
    is_https: bool = False

    def header(self, name: str) -> str | None:
        """HTTP header names are case-insensitive, so look them up that way."""
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return None

    def header_list(self, name: str) -> list[str]:
        """All values for a repeated header (Set-Cookie can appear many times).

        A dict cannot hold the same key twice, so http_client stores repeats as
        'Set-Cookie', 'Set-Cookie#1', 'Set-Cookie#2'. Strip that suffix when matching,
        or every cookie after the first is silently ignored.
        """
        wanted = name.lower()
        return [v for k, v in self.headers.items() if k.split("#", 1)[0].lower() == wanted]


@dataclass
class Finding:
    check_id: str      # short stable id, e.g. "missing-csp"
    severity: Severity
    title: str         # one line, what is wrong
    evidence: str      # what we actually saw, so a reader can verify it
    fix: str           # what a developer should do
    url: str = ""
    owasp: str = ""    # OWASP Top 10 category, e.g. "Security Misconfiguration"



# OWASP Top 10 (2025 edition) categories our findings fall under.
OWASP_ACCESS = "A01:2025 Broken Access Control"
OWASP_CONFIG = "A02:2025 Security Misconfiguration"