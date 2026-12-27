"""Runs every check against one target and collects the findings."""
from .checks import PAGE_CHECKS
from .checks.exposed_paths import check_exposed_paths
from .checks.open_folders import check_open_folders
from .http_client import Client
from .models import Finding
from .safety import check_target


def scan(url: str, permission_given: bool = False, delay: float = 0.3) -> list[Finding]:
    check_target(url, permission_given)  # refuses non-local targets

    client = Client(delay_seconds=delay)
    home = client.get(url)
    if home is None:
        raise ConnectionError(
            f"Could not reach {url}. Is the app running? "
            "Try: python targets/vulnerable_app.py"
        )

    findings: list[Finding] = []
    for check in PAGE_CHECKS:
        findings.extend(check(home))
    findings.extend(check_exposed_paths(url, client.get))
    findings.extend(check_open_folders(url, client.get))

    # Most urgent first; ties broken alphabetically so output is stable.
    return sorted(findings, key=lambda f: (-f.severity, f.check_id, f.url))
