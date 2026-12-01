"""Refuse to scan anything you have not been given permission to scan.

Scanning a website you do not own or have written permission to test can be a
criminal offence in Canada (Criminal Code s.342.1, unauthorised use of a computer)
and in most other countries. This is not legal advice, but the safe rule is simple:
only ever point this tool at a target you control.

By default this module allows only loopback addresses. To scan anything else you
must pass --i-have-permission, which is there to make you stop and think, not to
make it legal.
"""
from urllib.parse import urlparse

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


class NotAllowed(Exception):
    """Raised when a target is outside the allowed set."""


def is_loopback(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in LOOPBACK_HOSTS


def check_target(url: str, permission_given: bool = False) -> None:
    """Raise NotAllowed unless the target is loopback or permission was asserted."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise NotAllowed(f"URL must start with http:// or https:// (got {url!r})")
    if not parsed.hostname:
        raise NotAllowed(f"Could not read a hostname from {url!r}")
    if is_loopback(url) or permission_given:
        return
    raise NotAllowed(
        f"Refusing to scan {parsed.hostname}: it is not a local address.\n"
        "Scan OWASP Juice Shop or your own app on localhost instead.\n"
        "If you own this host or have WRITTEN permission to test it, re-run with "
        "--i-have-permission."
    )
