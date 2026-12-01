from src.checks.exposed_paths import check_exposed_paths
from src.models import Finding, Page, Severity
from src.report import counts, exit_code, to_console, to_json


def fake_fetch(found: dict):
    """Return a fetch function that only 'finds' the given paths."""
    def fetch(url: str):
        for path, body in found.items():
            if url.endswith(path):
                return Page(url=url, status=200, headers={}, body=body)
        return Page(url=url, status=404, headers={}, body="")
    return fetch


def test_exposed_env_file_is_found():
    findings = check_exposed_paths("http://localhost:8000", fake_fetch({"/.env": "SECRET=x"}))
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert ".env" in findings[0].title


def test_nothing_found_when_everything_is_404():
    assert check_exposed_paths("http://localhost:8000", fake_fetch({})) == []


def test_empty_200_response_is_not_reported():
    """A 200 with an empty body is usually a catch-all route, not a real file."""
    assert check_exposed_paths("http://localhost:8000", fake_fetch({"/.env": "   "})) == []


def test_unreachable_target_does_not_crash_the_check():
    assert check_exposed_paths("http://localhost:8000", lambda url: None) == []


def _finding(sev):
    return Finding(check_id="x", severity=sev, title="t", evidence="e", fix="f", url="u")


def test_exit_code_is_nonzero_only_for_high():
    assert exit_code([_finding(Severity.MEDIUM), _finding(Severity.LOW)]) == 0
    assert exit_code([_finding(Severity.HIGH)]) == 1
    assert exit_code([]) == 0


def test_counts_and_output_formats():
    findings = [_finding(Severity.HIGH), _finding(Severity.LOW)]
    assert counts(findings)["HIGH"] == 1
    text = to_console(findings, "http://localhost", colour=False)
    assert "[HIGH]" in text and "2 findings" in text
    assert '"severity": "HIGH"' in to_json(findings, "http://localhost")


def test_empty_report_does_not_claim_the_site_is_secure():
    text = to_console([], "http://localhost", colour=False)
    assert "does NOT mean the site is secure" in text
